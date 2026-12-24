package bareproof.interop.stub

/* An issuer and a verifier on one local HTTPS port, written from SPEC.md sections 6, 7 and 9. */

import bareproof.interop.issuerCertificate
import bareproof.interop.mlDsaKeyFromSeed
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.asn1.ASN1
import org.multipaz.asn1.ASN1Integer
import org.multipaz.asn1.ASN1Sequence
import org.multipaz.asn1.ASN1TagClass
import org.multipaz.asn1.ASN1Encoding
import org.multipaz.asn1.ASN1TaggedObject
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509KeyUsage

/** Where the stub differs from SPEC.md, to see what Multipaz does about it. */
data class Behaviour(
    val facts: List<Fact> = listOf(OVER_18),
    val txCode: String? = "12345678",
    /** `null` leaves the list out of the metadata. */
    val dpopAlgorithms: List<String>? = listOf("ML-DSA-65"),
    val proofAlgorithms: List<String>? = listOf("ML-DSA-65"),
    val refreshTokens: Boolean = false,
    val expiresIn: Int = 600,
    val batchSize: Int = 20,
    /** Put `authorization_details` in the token reply when the request had them. */
    val authorizationDetails: Boolean = true,
    val encrypt: Boolean = true,
    val sameDevice: Boolean = true,
    /** Host in the TLS certificate, if not the servers' own. */
    val tlsHost: String? = null,
    /** Host in the request-signing certificate, if not the site's own. */
    val siteCertificateHost: String? = null,
    /** Changes the signed request JWT before it is served. */
    val tamperRequest: (String) -> String = { it },
    /** Changes the request's claims before they are signed. */
    val editRequest: (JsonObject) -> JsonObject = { it },
    /** Paths answered with a 302 to the same path plus `/moved`, which would serve the real thing. */
    val redirects: Set<String> = emptySet(),
    /** The `redirect_uri` sent back to the wallet, if not the usual one. */
    val redirectUri: String? = null,
    /** Runs when an answer arrives, before it is read. If it throws, the wallet gets no proper reply. */
    val onAnswer: () -> Unit = {},
)

/** One request a site made and what came back. */
class Asked(val groups: List<List<Fact>>) {
    val id = b64(randomBytes(16))
    val answerId = b64(randomBytes(16))
    val state = b64(randomBytes(16))
    val nonce = b64(randomBytes(16))
    val key = AnswerKey()
    var jwt = ""
    @Volatile var used = false
    /** The facts proved, if the answer passed every check. */
    @Volatile var proved: List<Fact>? = null
    /** The `error` the wallet posted instead of an answer. */
    @Volatile var walletError: String? = null
    @Volatile var deviceKeys: List<String> = emptyList()
    /** The `vp_token` that arrived, whether or not it passed. */
    @Volatile var vpToken: JsonObject? = null
}

private class Token(val config: String, val thumbprint: String) {
    var usedUp = false
}

private val counter = AtomicInteger()

/** Runs `keytool` to make an ordinary self-signed P-256 TLS certificate. Returns key store and PEM. */
fun tlsCertificate(dir: File, vararg hosts: String): Pair<KeyStore, File> {
    val keytool = File(System.getProperty("java.home"), "bin/keytool").path
    val store = File(dir, "tls-${counter.incrementAndGet()}.p12")
    val pem = File(dir, "${store.nameWithoutExtension}.pem")
    fun run(vararg args: String) {
        val process = ProcessBuilder(keytool, *args).redirectErrorStream(true).start()
        val output = process.inputStream.readBytes().decodeToString()
        check(process.waitFor() == 0) { output }
    }
    run(
        "-genkeypair", "-keyalg", "EC", "-groupname", "secp256r1", "-sigalg", "SHA256withECDSA",
        "-alias", "tls", "-dname", "CN=${hosts.first()}", "-validity", "2",
        "-ext", "SAN=" + hosts.joinToString(",") { "dns:$it" },
        "-storetype", "PKCS12", "-keystore", store.path, "-storepass", "throwaway",
    )
    run("-exportcert", "-rfc", "-alias", "tls", "-keystore", store.path, "-storepass", "throwaway", "-file", pem.path)
    val keyStore = KeyStore.getInstance("PKCS12")
    store.inputStream().use { keyStore.load(it, "throwaway".toCharArray()) }
    return keyStore to pem
}

class Stub(val behaviour: Behaviour = Behaviour()) : AutoCloseable {
    // A new host name each time: Multipaz caches issuer metadata by URL for five minutes.
    private val number = "${ProcessHandle.current().pid()}-${counter.incrementAndGet()}"
    val issuerHost = "id-$number.example"
    val siteHost = "shop-$number.example"
    private val issuerId = "https://$issuerHost"
    private val clientId = "x509_san_dns:$siteHost"

    private val directory = kotlin.io.path.createTempDirectory("stub").toFile()
    private val server: HttpsServer
    private val executor = Executors.newFixedThreadPool(8)
    /** The PEM file to pass as `--ca`. */
    val ca: File

    private val issuerKey = MlDsaKey()
    private val siteKey = MlDsaKey()
    private val issuerCertificate: ByteArray
    private val siteCertificate: ByteArray
    private val nonceKey = randomBytes(32)

    private val codes = ConcurrentHashMap<String, String>()
    private val wrongTxCodes = AtomicInteger()
    private val tokens = ConcurrentHashMap<String, Token>()
    private val refreshTokens = ConcurrentHashMap<String, Token>()
    private val usedNonces = ConcurrentHashMap.newKeySet<String>()
    private val seenJtis = ConcurrentHashMap.newKeySet<String>()
    private val asked = ConcurrentHashMap<String, Asked>()

    /** Every request as "METHOD path", and every refusal as "error: reason", in order. */
    val requests = CopyOnWriteArrayList<String>()
    val refusals = CopyOnWriteArrayList<String>()
    val tokenForms = CopyOnWriteArrayList<Map<String, String>>()
    val tokenContentTypes = CopyOnWriteArrayList<List<String>>()
    val credentialBodies = CopyOnWriteArrayList<JsonObject>()
    val proofHeaders = CopyOnWriteArrayList<JsonObject>()
    val proofClaims = CopyOnWriteArrayList<JsonObject>()
    val answerForms = CopyOnWriteArrayList<Map<String, String>>()

    init {
        val (store, pem) = tlsCertificate(directory, *(behaviour.tlsHost?.let { arrayOf(it) } ?: arrayOf(issuerHost, siteHost)))
        ca = pem
        val keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keys.init(store, "throwaway".toCharArray())
        val ssl = SSLContext.getInstance("TLS").apply { init(keys.keyManagers, null, null) }
        issuerCertificate = runBlocking {
            issuerCertificate(mlDsaKeyFromSeed(issuerKey.seed), Algorithm.ML_DSA_65, Clock.System.now() - 30.days, Clock.System.now() + 400.days)
        }.encoded.toByteArray()
        siteCertificate = runBlocking { siteCertificate(behaviour.siteCertificateHost ?: siteHost) }
        server = HttpsServer.create(InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0)
        server.httpsConfigurator = HttpsConfigurator(ssl)
        server.executor = executor
        server.createContext("/") { handle(it) }
        server.start()
    }

    val port get() = server.address.port

    /** The `--connect` and `--ca` options that reach this stub. */
    val options: List<String>
        get() = listOf("--connect", "$issuerHost=$port", "--connect", "$siteHost=$port", "--ca", ca.path)

    /** SPEC.md section 4: the issuer's kind of certificate plus one dNSName. */
    private suspend fun siteCertificate(host: String): ByteArray {
        val key = mlDsaKeyFromSeed(siteKey.seed)
        val name = X500Name.fromName("CN=Stub site")
        val alternativeName = ASN1.encode(
            ASN1Sequence(listOf(ASN1TaggedObject(ASN1TagClass.CONTEXT_SPECIFIC, ASN1Encoding.PRIMITIVE, 2, host.encodeToByteArray())))
        )
        return X509Cert.Builder(
            publicKey = key.publicKey,
            signingKey = AsymmetricKey.AnonymousExplicit(key, Algorithm.ML_DSA_65),
            serialNumber = ASN1Integer(2L),
            subject = name,
            issuer = name,
            validFrom = Clock.System.now() - 1.days,
            validUntil = Clock.System.now() + 30.days,
        )
            .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
            .setBasicConstraints(false, null)
            .addExtension("2.5.29.17", false, alternativeName)
            .build().encoded.toByteArray()
    }

    // Offers and requests, as the app behind the servers would make them.

    fun offer(fact: Fact = behaviour.facts.first()): String {
        val code = b64(randomBytes(32))
        codes[code] = fact.configId
        val offer = buildJsonObject {
            put("credential_issuer", issuerId)
            putJsonArray("credential_configuration_ids") { add(fact.configId) }
            putJsonObject("grants") {
                putJsonObject("urn:ietf:params:oauth:grant-type:pre-authorized_code") {
                    put("pre-authorized_code", code)
                    behaviour.txCode?.let {
                        putJsonObject("tx_code") {
                            put("length", it.length)
                            put("input_mode", "numeric")
                        }
                    }
                }
            }
        }
        return "openid-credential-offer://?credential_offer=" + URLEncoder.encode(offer.toString(), "UTF-8")
    }

    /** A request for one group of facts, or for any one of several groups. */
    fun ask(vararg groups: List<Fact> = arrayOf(listOf(behaviour.facts.first()))): Pair<String, Asked> {
        val request = Asked(groups.toList())
        val facts = request.groups.flatten()
        val ids = facts.indices.map { if (facts.size == 1) "proof" else "f$it" }
        val claims = buildJsonObject {
            put("client_id", clientId)
            put("response_type", "vp_token")
            put("response_mode", if (behaviour.encrypt) "direct_post.jwt" else "direct_post")
            put("response_uri", "https://$siteHost/bareproof/response/${request.answerId}")
            put("aud", "https://self-issued.me/v2")
            put("nonce", request.nonce)
            put("state", request.state)
            put("iat", now())
            put("exp", now() + 120)
            putJsonObject("dcql_query") {
                putJsonArray("credentials") {
                    facts.forEachIndexed { index, fact ->
                        addJsonObject {
                            put("id", ids[index])
                            put("format", "mso_mdoc")
                            putJsonObject("meta") { put("doctype_value", fact.docType) }
                            putJsonArray("claims") {
                                addJsonObject {
                                    putJsonArray("path") { add(fact.docType); add(fact.element) }
                                    put("intent_to_retain", false)
                                }
                            }
                        }
                    }
                }
                if (request.groups.size > 1) {
                    var next = 0
                    putJsonArray("credential_sets") {
                        addJsonObject {
                            putJsonArray("options") {
                                request.groups.forEach { group ->
                                    add(buildJsonArray { group.forEach { _ -> add(ids[next++]) } })
                                }
                            }
                        }
                    }
                }
            }
            putJsonObject("client_metadata") {
                if (behaviour.encrypt) {
                    putJsonObject("jwks") { putJsonArray("keys") { add(request.key.jwk) } }
                    putJsonArray("encrypted_response_enc_values_supported") { add("A256GCM") }
                }
                putJsonObject("vp_formats_supported") {
                    putJsonObject("mso_mdoc") {
                        putJsonArray("issuerauth_alg_values") { add(-49) }
                        putJsonArray("deviceauth_alg_values") { add(-49) }
                    }
                }
            }
        }
        val header = buildJsonObject {
            put("typ", "oauth-authz-req+jwt")
            put("alg", "ML-DSA-65")
            putJsonArray("x5c") { add(Base64.getEncoder().encodeToString(siteCertificate)) }
        }
        request.jwt = behaviour.tamperRequest(signJwt(header, behaviour.editRequest(claims), siteKey))
        asked[request.id] = request
        val link = "openid4vp://?client_id=" + URLEncoder.encode(clientId, "UTF-8") +
            "&request_uri=" + URLEncoder.encode("https://$siteHost/bareproof/request/${request.id}", "UTF-8")
        return link to request
    }

    /** What the app does when a user loses a fact (SPEC.md, "Refills"). */
    fun revokeRefreshTokens() = refreshTokens.clear()

    // HTTP.

    private class Reply(val status: Int, val type: String, val body: ByteArray)

    private fun reply(body: JsonObject, status: Int = 200) = Reply(status, "application/json", body.toString().encodeToByteArray())

    private fun handle(exchange: HttpExchange) {
        val asSent = exchange.requestURI.path
        val method = exchange.requestMethod
        requests.add("$method $asSent")
        val moved = asSent.endsWith("/moved")
        val path = asSent.removeSuffix("/moved")
        if (!moved && behaviour.redirects.any { path.startsWith(it) }) {
            exchange.responseHeaders.add("Location", "https://${exchange.requestHeaders.getFirst("Host")}$path/moved")
            exchange.sendResponseHeaders(302, -1)
            exchange.close()
            return
        }
        val reply = try {
            val host = exchange.requestHeaders.getFirst("Host")?.substringBefore(':')
            val body = exchange.requestBody.readNBytes(1_048_577)
            need(body.size <= 1_048_576, "invalid_request") { "too large" }
            when {
                host == issuerHost && method == "GET" && path == "/.well-known/openid-credential-issuer" -> reply(issuerMetadata())
                host == issuerHost && method == "GET" && path == "/.well-known/oauth-authorization-server" -> reply(serverMetadata())
                host == issuerHost && method == "POST" && path == "/token" -> reply(token(exchange, body.decodeToString()))
                host == issuerHost && method == "POST" && path == "/nonce" -> reply(buildJsonObject { put("c_nonce", newNonce()) })
                host == issuerHost && method == "POST" && path == "/credential" -> reply(credential(exchange, body.decodeToString()))
                host == siteHost && method == "GET" && path.startsWith("/bareproof/request/") -> {
                    val request = asked[path.substringAfterLast('/')]
                    if (request == null || request.used) Reply(404, "text/plain", ByteArray(0))
                    else Reply(200, "application/oauth-authz-req+jwt", request.jwt.encodeToByteArray())
                }
                host == siteHost && method == "POST" && path.startsWith("/bareproof/response/") ->
                    reply(answer(path.substringAfterLast('/'), form(body.decodeToString())))
                else -> Reply(404, "text/plain", ByteArray(0))
            }
        } catch (e: Refused) {
            refusals.add("${e.error}: ${e.reason}")
            reply(buildJsonObject { put("error", e.error) }, e.status)
        } catch (e: Exception) {
            refusals.add("crash: $e")
            reply(buildJsonObject { put("error", "server_error") }, 500)
        }
        exchange.responseHeaders.add("Content-Type", reply.type)
        exchange.responseHeaders.add("Cache-Control", "no-store")
        exchange.sendResponseHeaders(reply.status, if (reply.body.isEmpty()) -1 else reply.body.size.toLong())
        if (reply.body.isNotEmpty()) exchange.responseBody.write(reply.body)
        exchange.close()
    }

    private fun form(body: String): Map<String, String> {
        val pairs = body.split('&').filter { it.isNotEmpty() }.map {
            URLDecoder.decode(it.substringBefore('='), "UTF-8") to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8")
        }
        need(pairs.map { it.first }.toSet().size == pairs.size, "invalid_request") { "repeated field in $pairs" }
        return pairs.toMap()
    }

    // Issuer.

    private fun issuerMetadata() = buildJsonObject {
        put("credential_issuer", issuerId)
        put("credential_endpoint", "$issuerId/credential")
        put("nonce_endpoint", "$issuerId/nonce")
        putJsonObject("batch_credential_issuance") { put("batch_size", behaviour.batchSize) }
        putJsonObject("credential_configurations_supported") {
            behaviour.facts.forEach { fact ->
                putJsonObject(fact.configId) {
                    put("format", "mso_mdoc")
                    put("doctype", fact.docType)
                    putJsonArray("cryptographic_binding_methods_supported") { add("cose_key") }
                    putJsonArray("credential_signing_alg_values_supported") { add(-49) }
                    putJsonObject("proof_types_supported") {
                        putJsonObject("jwt") {
                            behaviour.proofAlgorithms?.let { list ->
                                putJsonArray("proof_signing_alg_values_supported") { list.forEach { add(it) } }
                            }
                        }
                    }
                    putJsonObject("credential_metadata") {
                        putJsonArray("display") { addJsonObject { put("name", fact.configId) } }
                        putJsonArray("claims") {
                            addJsonObject { putJsonArray("path") { add(fact.docType); add(fact.element) } }
                        }
                    }
                }
            }
        }
    }

    private fun serverMetadata() = buildJsonObject {
        put("issuer", issuerId)
        put("token_endpoint", "$issuerId/token")
        putJsonArray("grant_types_supported") {
            add("urn:ietf:params:oauth:grant-type:pre-authorized_code")
            add("refresh_token")
        }
        putJsonArray("token_endpoint_auth_methods_supported") { add("none") }
        behaviour.dpopAlgorithms?.let { list -> putJsonArray("dpop_signing_alg_values_supported") { list.forEach { add(it) } } }
        put("pre-authorized_grant_anonymous_access_supported", true)
    }

    private fun dpop(exchange: HttpExchange, url: String, accessToken: String?, status: Int = 400): SignedJwt {
        val proofs = exchange.requestHeaders["DPoP"].orEmpty()
        need(proofs.size == 1, "invalid_dpop_proof") { "${proofs.size} DPoP headers" }
        val jwt = verifyJwt(proofs.single(), "dpop+jwt", "invalid_dpop_proof", status)
        fun check(condition: Boolean, reason: String) {
            if (!condition) throw Refused("invalid_dpop_proof", reason, status)
        }
        check(jwt.claims.text("htm") == "POST", "htm")
        check(jwt.claims.text("htu") == url, "htu is ${jwt.claims["htu"]}, not $url")
        val issued = jwt.claims["iat"]?.jsonPrimitive?.long
        check(issued != null && kotlin.math.abs(now() - issued) <= 300, "iat is ${jwt.claims["iat"]}")
        val jti = jwt.claims.text("jti")
        check(jti != null && jti.length in 1..128, "jti")
        check(seenJtis.add("${jwt.thumbprint} $jti"), "jti used before")
        if (accessToken != null) {
            check(jwt.claims.text("ath") == b64(sha256(accessToken.encodeToByteArray())), "ath")
        } else {
            check("ath" !in jwt.claims, "ath on a token request")
        }
        return jwt
    }

    private fun token(exchange: HttpExchange, body: String): JsonObject {
        val types = exchange.requestHeaders["Content-Type"].orEmpty()
        tokenContentTypes.add(types.toList())
        need(
            types.isNotEmpty() && types.map { it.substringBefore(';').trim() }.toSet() == setOf("application/x-www-form-urlencoded"),
            "invalid_request",
        ) { "content type $types" }
        val form = form(body)
        tokenForms.add(form)
        val proof = dpop(exchange, "$issuerId/token", null)
        val config: String
        var refresh: String? = null
        when (form["grant_type"]) {
            "urn:ietf:params:oauth:grant-type:pre-authorized_code" -> {
                val code = form["pre-authorized_code"]
                config = codes[code] ?: throw Refused("invalid_grant", "unknown code")
                if (behaviour.txCode == null) {
                    need("tx_code" !in form, "invalid_request") { "tx_code not expected" }
                } else {
                    need("tx_code" in form, "invalid_request") { "tx_code missing" }
                    if (form["tx_code"] != behaviour.txCode) {
                        if (wrongTxCodes.incrementAndGet() >= 3) codes.remove(code)
                        throw Refused("invalid_grant", "wrong tx_code")
                    }
                }
                need(codes.remove(code) != null, "invalid_grant") { "code used" }
                if (behaviour.refreshTokens) {
                    refresh = b64(randomBytes(32))
                    refreshTokens[refresh] = Token(config, proof.thumbprint)
                }
            }
            "refresh_token" -> {
                val held = refreshTokens[form["refresh_token"]] ?: throw Refused("invalid_grant", "unknown refresh token")
                need(held.thumbprint == proof.thumbprint, "invalid_grant") { "refresh token under another key" }
                config = held.config
                refresh = form["refresh_token"]
            }
            else -> throw Refused("unsupported_grant_type", "${form["grant_type"]}")
        }
        val access = b64(randomBytes(32))
        tokens[access] = Token(config, proof.thumbprint)
        return buildJsonObject {
            put("access_token", access)
            put("token_type", "DPoP")
            put("expires_in", behaviour.expiresIn)
            refresh?.let { put("refresh_token", it) }
            if ("authorization_details" in form && behaviour.authorizationDetails) {
                putJsonArray("authorization_details") {
                    addJsonObject {
                        put("type", "openid_credential")
                        put("credential_configuration_id", config)
                        putJsonArray("credential_identifiers") { add(config) }
                    }
                }
            }
        }
    }

    private fun newNonce(): String {
        val random = randomBytes(16)
        val expiry = java.nio.ByteBuffer.allocate(8).putLong(now() + 300).array()
        val mac = hmac(nonceKey, "bareproof-nonce".encodeToByteArray() + issuerId.encodeToByteArray() + random + expiry)
        return b64(random + expiry + mac)
    }

    private fun checkNonce(nonce: String) {
        val bytes = unb64(nonce)
        need(bytes.size == 56, "invalid_nonce") { "size" }
        val expiry = bytes.copyOfRange(16, 24)
        val mac = hmac(nonceKey, "bareproof-nonce".encodeToByteArray() + issuerId.encodeToByteArray() + bytes.copyOfRange(0, 16) + expiry)
        need(mac.contentEquals(bytes.copyOfRange(24, 56)), "invalid_nonce") { "forged" }
        need(java.nio.ByteBuffer.wrap(expiry).long > now(), "invalid_nonce") { "expired" }
    }

    @Synchronized
    private fun credential(exchange: HttpExchange, body: String): JsonObject {
        val authorization = exchange.requestHeaders.getFirst("Authorization").orEmpty()
        need(authorization.startsWith("DPoP "), "invalid_token") { "no DPoP token" }
        val access = authorization.removePrefix("DPoP ")
        val token = tokens[access]?.takeUnless { it.usedUp } ?: throw Refused("invalid_token", "unknown or used", 401)
        val proof = dpop(exchange, "$issuerId/credential", access, status = 401)
        need(proof.thumbprint == token.thumbprint, "invalid_token") { "another DPoP key" }
        val request = json(body)
        credentialBodies.add(request)
        need(("credential_identifier" in request) != ("credential_configuration_id" in request), "invalid_credential_request") { "identifiers" }
        val config = request.text("credential_identifier") ?: request.text("credential_configuration_id")
        need(config == token.config, "unknown_credential_identifier") { "$config" }
        val fact = behaviour.facts.single { it.configId == config }
        val jwts = request["proofs"]!!.jsonObject["jwt"]!!.jsonArray
        need(jwts.size in 1..behaviour.batchSize, "invalid_proof") { "${jwts.size} proofs" }
        val nonces = mutableSetOf<String>()
        val keys = jwts.map { element ->
            val jwt = verifyJwt(element.jsonPrimitive.content, "openid4vci-proof+jwt", "invalid_proof")
            proofHeaders.add(jwt.header)
            proofClaims.add(jwt.claims)
            need(jwt.claims.text("aud") == issuerId, "invalid_proof") { "aud ${jwt.claims["aud"]}" }
            val issued = jwt.claims["iat"]?.jsonPrimitive?.long
            need(issued != null && kotlin.math.abs(now() - issued) <= 300, "invalid_proof") { "iat ${jwt.claims["iat"]}" }
            nonces.add(jwt.claims.text("nonce") ?: throw Refused("invalid_nonce", "none"))
            need(jwt.thumbprint != proof.thumbprint, "invalid_proof") { "the DPoP key" }
            jwt.key
        }
        need(keys.map(::b64).toSet().size == keys.size, "invalid_proof") { "a key twice" }
        need(nonces.size == 1, "invalid_nonce") { "${nonces.size} nonces" }
        val nonce = nonces.single()
        checkNonce(nonce)
        need(usedNonces.add(nonce), "invalid_nonce") { "used" }
        token.usedUp = true
        val signed = weekStart(now())
        return buildJsonObject {
            putJsonArray("credentials") {
                keys.forEach { key ->
                    addJsonObject {
                        put("credential", b64(issuerSigned(fact, key, issuerKey, issuerCertificate, signed, signed + 3 * 604800)))
                    }
                }
            }
        }
    }

    // Verifier.

    private fun answer(answerId: String, form: Map<String, String>): JsonObject {
        answerForms.add(form)
        behaviour.onAnswer()
        val request = asked.values.singleOrNull { it.answerId == answerId } ?: throw Refused("invalid_request", "unknown answer ID")
        synchronized(request) {
            need(!request.used, "invalid_request") { "answered already" }
            val vpToken: JsonObject
            val state: String?
            if ("error" in form) {
                need(form["state"] == request.state, "invalid_request") { "state" }
                request.used = true
                request.walletError = form["error"]
                return done()
            }
            if (behaviour.encrypt) {
                need(form.keys == setOf("response"), "invalid_request") { "fields ${form.keys}" }
                val content = json(request.key.decrypt(form.getValue("response")).decodeToString())
                state = content.text("state")
                vpToken = content["vp_token"]!!.jsonObject
            } else {
                need(form.keys == setOf("state", "vp_token"), "invalid_request") { "fields ${form.keys}" }
                state = form["state"]
                vpToken = json(form.getValue("vp_token"))
            }
            need(state == request.state, "invalid_request") { "state inside is $state" }
            request.used = true
            request.vpToken = vpToken
            try {
                verify(request, vpToken)
            } catch (e: Refused) {
                // SPEC.md: the same reply for a valid and an invalid proof.
                refusals.add("${e.error}: ${e.reason}")
            } catch (e: Exception) {
                refusals.add("crash: $e")
            }
            return done()
        }
    }

    /** Runs the verifier's checks again, so that tests can show they refuse a changed answer. */
    fun recheck(request: Asked, vpToken: JsonObject) = verify(request, vpToken)

    private fun verify(request: Asked, vpToken: JsonObject) {
        val facts = request.groups.flatten()
        val ids = facts.indices.map { if (facts.size == 1) "proof" else "f$it" }
        var next = 0
        val groups = request.groups.map { group -> group.associate { ids[next] to facts[next++] } }
        val group = groups.singleOrNull { it.keys == vpToken.keys }
            ?: throw Refused("profile", "vp_token has ${vpToken.keys}, expected one of ${groups.map { it.keys }}")
        val transcript = sessionTranscript(
            clientId,
            request.nonce,
            request.key.thumbprint.takeIf { behaviour.encrypt },
            "https://$siteHost/bareproof/response/${request.answerId}",
        )
        val keys = group.map { (id, fact) ->
            val presented = (vpToken[id] as JsonArray).single().jsonPrimitive.content
            b64(verifyPresentation(unb64(presented), fact, issuerCertificate, issuerKey.public, transcript, now()))
        }
        need(keys.toSet().size == keys.size, "profile") { "two entries use one device key" }
        request.deviceKeys = keys
        request.proved = group.values.toList()
    }

    private fun done(): JsonObject = buildJsonObject {
        if (behaviour.sameDevice) {
            put("redirect_uri", behaviour.redirectUri ?: "https://$siteHost/done#response_code=${b64(randomBytes(16))}")
        }
    }

    private fun now() = System.currentTimeMillis() / 1000

    private fun weekStart(t: Long) = Math.floorDiv(t - 345600, 604800L) * 604800 + 345600

    override fun close() {
        server.stop(0)
        executor.shutdownNow()
        directory.deleteRecursively()
    }
}
