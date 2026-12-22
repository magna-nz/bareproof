package bareproof.interop

import bareproof.interop.stub.MlDsaKey
import bareproof.interop.stub.b64
import bareproof.interop.stub.json
import bareproof.interop.stub.sha256
import bareproof.interop.stub.signJwt
import bareproof.interop.stub.text
import io.ktor.client.request.forms.submitForm
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.parameters
import java.net.URLDecoder
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/** A hand-written wallet that gets one thing wrong at a time, so that the stub's checks are seen to work. */
class StubChecksTest {
    private class HandWallet(val session: Session, engine: Engine) {
        private val http = engine.client()
        private val issuer = "https://${session.stub.issuerHost}"
        val dpopKey = MlDsaKey()

        private fun jwk(key: MlDsaKey) = buildJsonObject { put("kty", "AKP"); put("alg", "ML-DSA-65"); put("pub", b64(key.public)) }

        private fun jwt(type: String, key: MlDsaKey, claims: JsonObject, signer: MlDsaKey = key) = signJwt(
            buildJsonObject { put("typ", type); put("alg", "ML-DSA-65"); put("jwk", jwk(key)) }, claims, signer,
        )

        fun dpop(path: String, token: String?, key: MlDsaKey = dpopKey, change: Pair<String, String>? = null): String {
            val claims = buildJsonObject {
                put("htm", "POST"); put("htu", "$issuer$path")
                put("iat", System.currentTimeMillis() / 1000); put("jti", b64(MlDsaKey().seed).take(20))
                token?.let { put("ath", b64(sha256(it.encodeToByteArray()))) }
            }
            return jwt("dpop+jwt", key, change?.let { JsonObject(claims + (it.first to JsonPrimitive(it.second))) } ?: claims)
        }

        suspend fun token(proof: String = dpop("/token", null)): JsonObject {
            val offer = json(URLDecoder.decode(session.stub.offer().substringAfter("credential_offer="), "UTF-8"))
            val code = offer.getValue("grants").jsonObject.values.single().jsonObject.text("pre-authorized_code")!!
            val reply = http.submitForm(
                "$issuer/token",
                parameters {
                    append("grant_type", "urn:ietf:params:oauth:grant-type:pre-authorized_code")
                    append("pre-authorized_code", code)
                    append("tx_code", "12345678")
                },
            ) { header("DPoP", proof) }
            return json(reply.bodyAsText())
        }

        suspend fun access(): String = token().getValue("access_token").jsonPrimitive.content

        suspend fun nonce() = json(http.post("$issuer/nonce").bodyAsText()).text("c_nonce")!!

        fun proof(
            nonce: String,
            key: MlDsaKey = MlDsaKey(),
            signer: MlDsaKey = key,
            audience: String = issuer,
            age: Long = 0,
        ) = jwt(
            "openid4vci-proof+jwt", key,
            buildJsonObject { put("aud", audience); put("iat", System.currentTimeMillis() / 1000 - age); put("nonce", nonce) },
            signer,
        )

        /** The stub's reply: how many credentials it issued, or its error code. */
        suspend fun credential(token: String, proofs: List<String>, dpop: String = dpop("/credential", token)): String {
            val body = buildJsonObject {
                put("credential_configuration_id", "age_over_18")
                putJsonObject("proofs") { putJsonArray("jwt") { proofs.forEach { add(it) } } }
            }
            val reply = json(
                http.post("$issuer/credential") {
                    header("Authorization", "DPoP $token")
                    header("DPoP", dpop)
                    setBody(body.toString())
                }.bodyAsText()
            )
            return reply.text("error") ?: "issued ${reply.getValue("credentials").jsonArray.size}"
        }
    }

    private fun wallet(block: suspend HandWallet.() -> Unit) = Session().use { session ->
        val net = Net(mapOf(session.stub.issuerHost to session.stub.port), session.stub.ca)
        Engine(net).use { engine -> runBlocking { HandWallet(session, engine).block() } }
    }

    @Test
    fun `a correct request is accepted once`() = wallet {
        val token = access()
        val nonce = nonce()
        assertEquals("issued 2", credential(token, listOf(proof(nonce), proof(nonce))))
        assertEquals("invalid_token", credential(token, listOf(proof(nonce()))))
    }

    @Test
    fun `DPoP on the token request`() = wallet {
        val bad = listOf(
            dpop("/token", null, change = "htu" to "https://other.example/token"),
            dpop("/token", null, change = "htm" to "GET"),
            dpop("/token", null, change = "jti" to ""),
            dpop("/token", "an ath that does not belong"),
        )
        for (proof in bad) assertEquals("invalid_dpop_proof", token(proof).text("error"))
        val once = dpop("/token", null)
        assertEquals(null, token(once).text("error"))
        assertEquals("invalid_dpop_proof", token(once).text("error"), "jti used twice")
    }

    @Test
    fun `DPoP on the credential request`() = wallet {
        val token = access()
        val proofs = listOf(proof(nonce()))
        assertEquals("invalid_dpop_proof", credential(token, proofs, dpop("/credential", null)), "no ath")
        assertEquals("invalid_dpop_proof", credential(token, proofs, dpop("/credential", "another token")))
        assertEquals("invalid_dpop_proof", credential(token, proofs, dpop("/token", token)), "htu")
        assertEquals("invalid_token", credential(token, proofs, dpop("/credential", token, key = MlDsaKey())))
        assertEquals("issued 1", credential(token, proofs), "refusals leave the token and nonce usable")
    }

    @Test
    fun `proofs and nonce`() = wallet {
        val token = access()
        val nonce = nonce()
        val twice = MlDsaKey()
        val forged = nonce.take(30) + (if (nonce[30] == 'A') 'B' else 'A') + nonce.drop(31)
        assertEquals("invalid_proof", credential(token, listOf(proof(nonce, signer = MlDsaKey()))))
        assertEquals("invalid_proof", credential(token, listOf(proof(nonce, audience = "https://other.example"))))
        assertEquals("invalid_proof", credential(token, listOf(proof(nonce, age = 3600))))
        assertEquals("invalid_proof", credential(token, listOf(proof(nonce, twice), proof(nonce, twice))))
        assertEquals("invalid_proof", credential(token, listOf(proof(nonce, dpopKey))), "the DPoP key")
        assertEquals("invalid_nonce", credential(token, listOf(proof(forged))))
        assertEquals("invalid_nonce", credential(token, listOf(proof(nonce), proof(nonce()))), "two nonces")
        assertEquals("issued 1", credential(token, listOf(proof(nonce))))
        assertEquals("invalid_nonce", credential(access(), listOf(proof(nonce))), "a used nonce")
    }
}
