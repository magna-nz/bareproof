package bareproof.phone

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.os.Build
import android.os.Process
import bareproof.interop.BeforePost
import bareproof.interop.TopUpHandler
import bareproof.interop.deleteUsed
import io.ktor.client.engine.HttpClientEngineFactory
import java.io.File
import java.security.KeyStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.crypto.Algorithm
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.AndroidPromptModel
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.provisioning.AuthorizationChallenge
import org.multipaz.provisioning.AuthorizationResponse
import org.multipaz.provisioning.CredentialKeyAttestation
import org.multipaz.provisioning.DocumentProvisioningSettings
import org.multipaz.provisioning.ProvisioningModel
import org.multipaz.provisioning.openid4vci.OpenID4VCIBackend
import org.multipaz.provisioning.openid4vci.OpenID4VCIClientPreferences
import org.multipaz.securearea.AndroidKeystoreSecureArea
import org.multipaz.securearea.BatchCreateKeyResult
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.KeyInfo
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.android.AndroidStorage

/** Refuses to make any key that is not ML-DSA-65. Multipaz can fall back to P-256 without a word. */
private class MlDsaOnly(private val inner: SecureArea) : SecureArea by inner {
    override suspend fun createKey(alias: String?, createKeySettings: CreateKeySettings): KeyInfo {
        require(createKeySettings)
        return inner.createKey(alias, createKeySettings)
    }

    override suspend fun batchCreateKey(numKeys: Int, createKeySettings: CreateKeySettings): BatchCreateKeyResult {
        require(createKeySettings)
        return inner.batchCreateKey(numKeys, createKeySettings)
    }

    private fun require(settings: CreateKeySettings) =
        check(settings.algorithm == Algorithm.ML_DSA_65) { "Refusing to make a ${settings.algorithm.name} key" }
}

private val PREFERENCES = OpenID4VCIClientPreferences(
    clientId = "bareproof-phone-test",
    redirectUrl = "https://wallet.invalid/redirect",
    locales = listOf("en-US"),
    signingAlgorithms = listOf(Algorithm.ML_DSA_65),
)
private val SETTINGS = DocumentProvisioningSettings(requestUserAuth = false)

private object NoBackend : OpenID4VCIBackend {
    private fun none(): Nothing = error("The server asked for a wallet attestation; there is none")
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

/** One wallet, saved in the app's private storage. */
class Wallet private constructor(private val store: DocumentStore, private val keys: SecureArea) {
    companion object {
        /** Android leaves this folder out of backups. */
        private fun folder(context: Context) = File(context.noBackupFilesDir, "wallets").apply { mkdirs() }

        /**
         * A deletion must be on disk before the answer is sent. Android's own settings can lose the last changes in a
         * power cut, which would bring a used credential back.
         */
        private fun database(file: File): SQLiteDatabase {
            if (Build.VERSION.SDK_INT < 28) return SQLiteDatabase.openOrCreateDatabase(file, null).apply { rawQuery("PRAGMA synchronous=FULL", null).use { it.moveToFirst() } }
            val settings = SQLiteDatabase.OpenParams.Builder().addOpenFlags(SQLiteDatabase.CREATE_IF_NECESSARY).setJournalMode("TRUNCATE").setSynchronousMode("FULL").build()
            return SQLiteDatabase.openDatabase(file, settings)
        }

        /** What SQLite says it uses, such as "truncate 2". 2 is FULL. */
        fun durability(context: Context): String {
            val file = File(folder(context), "check.db")
            return database(file).use { db ->
                listOf("journal_mode", "synchronous").joinToString(" ") { name -> db.rawQuery("PRAGMA $name", null).use { it.moveToFirst(); it.getString(0) } }
            }.also { SQLiteDatabase.deleteDatabase(file) }
        }

        /** Deletes every wallet, and its keys in the phone's key store. */
        fun deleteAll(context: Context) {
            val folder = folder(context)
            check(folder.deleteRecursively()) { "Could not delete the wallets" }
            val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            for (alias in keys.aliases().toList()) keys.deleteEntry(alias)
        }

        suspend fun open(context: Context, name: String): Wallet {
            require(name.matches(Regex("[a-z0-9-]+"))) { "Bad wallet name" }
            val storage = AndroidStorage(database(File(folder(context), "$name.db")))
            val inHardware = AndroidKeystoreSecureArea.Capabilities().mlDsaSupported
            val keys = MlDsaOnly(if (inHardware) AndroidKeystoreSecureArea.create(storage) else SoftwareSecureArea.create(storage))
            return Wallet(buildDocumentStore(storage, SecureAreaRepository.Builder().add(keys).build()) {}, keys)
        }
    }

    private val prompts = AndroidPromptModel.Builder().build()

    private fun model(engine: Engine) = ProvisioningModel(
        documentProvisioningHandler = TopUpHandler(keys, store, SETTINGS),
        httpClient = engine.client(),
        promptModel = prompts,
        authorizationSecureArea = keys,
    )

    private suspend fun describe(document: Document): JsonObject {
        val certified = document.getCertifiedCredentials().filterIsInstance<KeyBoundMdocCredential>()
        val algorithms = certified.map { it.secureArea.getKeyInfo(it.alias).algorithm.name }.distinct()
        return buildJsonObject {
            put("credentialCount", certified.size)
            put("unusedCount", certified.count { it.usageCount == 0 })
            put("docType", certified.firstOrNull()?.docType)
            putJsonArray("deviceKeyAlgorithms") { algorithms.forEach { add(it) } }
            putJsonArray("ids") { certified.forEach { add(it.identifier) } }
            put("keyStore", keys.displayName)
            put("refreshToken", document.authorizationData != null)
        }
    }

    suspend fun state(): JsonObject = buildJsonObject {
        put("ok", true)
        val documents = store.listDocuments().map { describe(it) }
        putJsonArray("documents") { documents.forEach { add(it) } }
    }

    suspend fun collect(offer: String, code: String?, engine: Engine): JsonObject {
        val model = model(engine)
        var refusal: String? = null
        return coroutineScope {
            val answering = launch {
                model.state.collect { state ->
                    if (state !is ProvisioningModel.Authorizing) return@collect
                    val challenge = state.authorizationChallenges.first()
                    refusal = when {
                        challenge !is AuthorizationChallenge.SecretText -> "The server wants a browser sign-in"
                        challenge.retry -> "The server refused the transaction code or the offer code (invalid_grant)"
                        code == null -> "The offer needs a transaction code"
                        else -> null
                    }
                    if (refusal == null) {
                        model.provideAuthorizationResponse(AuthorizationResponse.SecretText((challenge as AuthorizationChallenge.SecretText).id, code!!))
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

    suspend fun refill(engine: Engine): JsonObject = try {
        val documents = store.listDocuments().filter { it.authorizationData != null }
        check(documents.isNotEmpty()) { "No document in this wallet has a refresh token" }
        val model = model(engine)
        val fetched = documents.sumOf { model.openID4VCIRefreshCredentials(it, it.authorizationData!!, PREFERENCES, NoBackend) }
        JsonObject(state() + ("fetched" to JsonPrimitive(fetched)))
    } catch (e: Exception) {
        if (e is CancellationException) throw e
        failure(e)
    }

    /**
     * Always deletes a credential before its answer is sent.
     *
     * @param beforeDying If given, runs after the credential is deleted and before the answer leaves. Then the app is killed.
     */
    suspend fun present(link: String, engine: Engine, beforeDying: (() -> Unit)?): JsonObject {
        deleteUsed(store) // The app may have stopped after counting a use and before deleting it.
        return answer(link, BeforePost(engine) {
            deleteUsed(store)
            if (beforeDying != null) {
                beforeDying()
                Process.killProcess(Process.myPid())
                awaitCancellation() // Never sends, even if the kill takes a moment.
            }
        })
    }

    private suspend fun answer(link: String, engine: HttpClientEngineFactory<*>): JsonObject {
        val source = SimplePresentmentSource(
            documentStore = store,
            documentTypeRepository = DocumentTypeRepository(),
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc_no_user_auth"),
        )
        var presented = 0
        var errorRedirect: String? = null
        return try {
            val redirect = withContext(prompts) {
                uriSchemePresentment(
                    source = source, uri = link, appId = null, origin = null, httpClientEngineFactory = engine,
                    onTelemetry = { presented = it.numDocumentsPresented }, onErrorRedirectUri = { errorRedirect = it },
                )
            }
            buildJsonObject {
                put("ok", true)
                put("documentsPresented", presented)
                put("redirect_uri", redirect?.let(::JsonPrimitive) ?: JsonNull)
            }
        } catch (e: Throwable) {
            if (e is CancellationException) throw e
            JsonObject(failure(e) + ("redirect_uri" to (errorRedirect?.let(::JsonPrimitive) ?: JsonNull)))
        }
    }
}

fun failure(error: Throwable, message: String? = null): JsonObject = buildJsonObject {
    put("ok", false)
    put("error", message ?: error.message ?: error.javaClass.simpleName)
    putJsonArray("cause") { generateSequence(error) { it.cause }.take(8).forEach { add("${it.javaClass.name}: ${it.message}") } }
}
