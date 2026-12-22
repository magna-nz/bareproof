package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.OVER_18
import bareproof.interop.stub.Refused
import bareproof.interop.stub.b64
import bareproof.interop.stub.unb64
import kotlin.random.Random
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** The answer's forms, and proof that the stub's own checks are not vacuous. */
class AnswerTest {
    @Test
    fun `answers are encrypted`() = Session().use { session ->
        session.collected()
        session.proves(session.stub.ask(), OVER_18)
        assertEquals(setOf("response"), session.stub.answerForms.single().keys)
    }

    @Test
    fun `plain direct_post when encryption is off`() = Session(Behaviour(encrypt = false)).use { session ->
        session.collected()
        session.proves(session.stub.ask(), OVER_18)
        assertEquals(setOf("state", "vp_token"), session.stub.answerForms.single().keys)
    }

    @Test
    fun `cross device has no redirect_uri`() = Session(Behaviour(sameDevice = false)).use { session ->
        session.collected()
        assertEquals("null", session.proves(session.stub.ask(), OVER_18).text("redirect_uri"))
    }

    @Test
    fun `the stub refuses a changed or replayed answer`() = Session().use { session ->
        session.collected()
        val (link, request) = session.stub.ask()
        assertEquals(0, session.present(link).code)
        val vpToken = request.vpToken!!
        session.stub.recheck(request, vpToken) // unchanged, it passes
        val response = unb64(vpToken.getValue("proof").jsonArray.single().jsonPrimitive.content)
        fun refused(changed: ByteArray) = runCatching {
            session.stub.recheck(request, JsonObject(mapOf("proof" to JsonArray(listOf(JsonPrimitive(b64(changed)))))))
        }.isFailure
        val random = Random(1)
        val unnoticed = List(600) { random.nextInt(response.size) to random.nextInt(8) }.filter { (index, bit) ->
            !refused(response.copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() })
        }
        assertEquals(emptyList<Pair<Int, Int>>(), unnoticed, "bit flips the stub accepted")
        for (size in listOf(0, 1, response.size / 2, response.size - 1)) assertTrue(refused(response.copyOf(size)))
        assertTrue(refused(response + 0))
        // The same presentation against another request: another nonce, another transcript.
        val other = session.stub.ask().second
        val error = assertThrows(Refused::class.java) { session.stub.recheck(other, vpToken) }
        assertEquals("device_signature", error.error)
    }

    @Test
    fun `what Multipaz sends`() = Session().use { session ->
        session.collected()
        val stub = session.stub
        assertEquals(1, stub.tokenForms.size)
        assertEquals(
            setOf("grant_type", "pre-authorized_code", "tx_code", "authorization_details", "resource", "client_id", "redirect_uri"),
            stub.tokenForms.single().keys,
        )
        println("token content types: ${stub.tokenContentTypes.single()}")
        println("credential body keys: ${stub.credentialBodies.single().keys}")
        println("proof header keys: ${stub.proofHeaders.first().keys} claims: ${stub.proofClaims.first().keys}")
        assertEquals(5, stub.proofHeaders.size)
        assertEquals(setOf("credential_identifier", "proofs"), stub.credentialBodies.single().keys)
    }
}
