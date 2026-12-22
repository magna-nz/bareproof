package bareproof.interop

import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.claim.MdocClaim
import org.multipaz.crypto.Algorithm
import org.multipaz.document.Document
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.prompt.JvmPromptModel
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.DocumentProvisioningHandler
import org.multipaz.provisioning.DocumentProvisioningSettings
import org.multipaz.provisioning.ProvisioningModel
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.securearea.KeyAttestation
import org.multipaz.provisioning.CredentialKeyAttestation

private val PREFERENCES = OpenID4VCIClientPreferences(
    clientId = "bareproof-harness",
    redirectUrl = "https://wallet.invalid/redirect",
    locales = listOf("en-US"),
    signingAlgorithms = listOf(Algorithm.ML_DSA_65),
)

/** SPEC.md section 14: no user authentication, so Multipaz collects at most 5 credentials. */
private val SETTINGS = DocumentProvisioningSettings(requestUserAuth = false)

/** The wallet backend Multipaz asks for attestations. A server that wants one cannot be served. */
private object NoBackend : OpenID4VCIBackend {
    private fun none(): Nothing = error("The server asked for a wallet backend (attestation); there is none")
    override suspend fun getClientId(): String = PREFERENCES.clientId
    override suspend fun createJwtClientAssertion(authorizationServerIdentifier: String): String = none()
    override suspend fun createJwtWalletAttestation(keyAttestation: KeyAttestation): String = none()
    override suspend fun createJwtKeyAttestation(
        credentialKeyAttestations: List<CredentialKeyAttestation>,
        challenge: String,
        userAuthentication: List<String>?,
        keyStorage: List<String>?,
    ): String = none()
}

private fun model(wallet: Wallet, engine: Engine) = ProvisioningModel(
    documentProvisioningHandler = DocumentProvisioningHandler(
        secureArea = wallet.secureArea,
        documentStore = wallet.store,
        defaultDocumentProvisioningSettings = SETTINGS,
    ),
    httpClient = engine.client(),
    promptModel = JvmPromptModel.Builder().build(),
    authorizationSecureArea = wallet.secureArea,
)

private fun value(item: DataItem): JsonElement = when (item) {
    Simple.TRUE -> JsonPrimitive(true)
    Simple.FALSE -> JsonPrimitive(false)
    else -> JsonPrimitive(Cbor.toDiagnostics(item))
}

/** What the wallet now holds for one document. */
private suspend fun describe(document: Document): JsonObject {
    val certified = document.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
    val claims = certified.flatMap { credential ->
        credential.getClaims(null).filterIsInstance<MdocClaim>()
    }.distinctBy { it.namespaceName to it.dataElementName }
    val algorithms = certified.map { it.secureArea.getKeyInfo(it.alias).algorithm.name }.distinct()
    return buildJsonObject {
        put("credentialCount", certified.size)
        put("unusedCount", certified.count { it.usageCount == 0 })
        put("docType", certified.firstOrNull()?.docType)
        putJsonObject("claims") {
            claims.groupBy { it.namespaceName }.forEach { (namespace, elements) ->
                putJsonObject(namespace) { elements.forEach { put(it.dataElementName, value(it.value)) } }
            }
        }
        putJsonArray("deviceKeyAlgorithms") { algorithms.forEach { add(it) } }
        put("refreshToken", document.authorizationData != null)
    }
}

/** The error and every cause under it, outermost first. */
fun failure(error: Throwable, message: String? = null): JsonObject = buildJsonObject {
    put("ok", false)
    put("error", message ?: error.message ?: error.javaClass.simpleName)
    putJsonArray("cause") {
        generateSequence(error) { it.cause }.take(8).forEach { add("${it.javaClass.name}: ${it.message}") }
    }
}

/** Runs Multipaz's OpenID4VCI client on a credential offer link. */
suspend fun collect(offer: String, walletDir: File, txCode: String?, net: Net): JsonObject =
    Engine(net).use { engine ->
        withWallet(walletDir, create = true) { wallet ->
            val model = model(wallet, engine)
            var refusal: String? = null
            coroutineScope {
                // Answers Multipaz's request for the transaction code, once.
                val answering = launch {
                    model.state.collect { state ->
                        if (state !is ProvisioningModel.Authorizing) return@collect
                        val challenge = state.authorizationChallenges.first()
                        refusal = when {
                            challenge !is AuthorizationChallenge.SecretText ->
                                "The server wants a browser sign-in, which this harness cannot do"
                            challenge.retry -> "The server refused the transaction code or the offer code (invalid_grant)"
                            txCode == null -> "The offer needs a transaction code: pass --tx-code"
                            else -> null
                        }
                        if (refusal == null) {
                            model.provideAuthorizationResponse(
                                AuthorizationResponse.SecretText((challenge as AuthorizationChallenge.SecretText).id, txCode!!)
                            )
                        } else {
                            model.cancel()
                        }
                    }
                }
                try {
                    val document = model.launchOpenID4VCIProvisioning(offer, PREFERENCES, NoBackend).await()
                    JsonObject(mapOf("ok" to JsonPrimitive(true)) + describe(document))
                } catch (e: CancellationException) {
                    failure(e, refusal ?: throw e)
                } catch (e: Exception) {
                    failure(e)
                } finally {
                    answering.cancel()
                }
            }
        }
    }

/** Uses each stored refresh token to replace used and expiring credentials. */
suspend fun refill(walletDir: File, net: Net): JsonObject = Engine(net).use { engine ->
    withWallet(walletDir, create = false) { wallet ->
        try {
            val documents = wallet.store.listDocuments().filter { it.authorizationData != null }
            check(documents.isNotEmpty()) { "No document in this wallet has a refresh token" }
            val model = model(wallet, engine)
            val fetched = documents.map { document ->
                model.openID4VCIRefreshCredentials(document, document.authorizationData!!, PREFERENCES, NoBackend)
            }
            val described = documents.map { describe(wallet.store.lookupDocument(it.identifier)!!) }
            buildJsonObject {
                put("ok", true)
                put("fetched", fetched.sum())
                putJsonArray("documents") { described.forEach { add(it) } }
            }
        } catch (e: Exception) {
            if (e is CancellationException) throw e
            failure(e)
        }
    }
}
