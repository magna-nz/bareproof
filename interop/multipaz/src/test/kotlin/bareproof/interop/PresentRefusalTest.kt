package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.Fact
import bareproof.interop.stub.OVER_18
import bareproof.interop.stub.b64
import bareproof.interop.stub.unb64
import java.net.URLEncoder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** A request the wallet must not answer: nothing is sent to `response_uri` and nothing is spent. */
class PresentRefusalTest {
    private fun refused(behaviour: Behaviour, reason: String, link: (String) -> String = { it }) =
        Session(behaviour).use { session ->
            session.collected()
            val (made, request) = session.stub.ask()
            val ran = session.present(link(made))
            assertEquals(1, ran.code, ran.line)
            assertContains(ran.causes, reason)
            assertEquals(emptyList<Map<String, String>>(), session.stub.answerForms.toList(), "something was posted")
            assertTrue(request.proved == null && usage(session.wallet).all { it == 0 }) { ran.line }
        }

    private fun edit(name: String, value: String) = Behaviour(editRequest = { JsonObject(it + (name to JsonPrimitive(value))) })

    private fun number(name: String, offset: Long) = Behaviour(
        editRequest = { JsonObject(it + (name to JsonPrimitive(System.currentTimeMillis() / 1000 + offset))) },
    )

    private fun tamper(part: Int, change: (ByteArray) -> ByteArray) = Behaviour(
        tamperRequest = { jwt ->
            jwt.split('.').mapIndexed { index, text -> if (index == part) b64(change(unb64(text))) else text }.joinToString(".")
        },
    )

    @Test
    fun `changed claims`() = refused(
        tamper(1) { it.decodeToString().replace("age_over_18", "age_over_21").encodeToByteArray() },
        "ML-DSA signature verification failed",
    )

    @Test
    fun `changed signature`() = refused(
        tamper(2) { bytes -> bytes.also { it[100] = (it[100] + 1).toByte() } },
        "ML-DSA signature verification failed",
    )

    @Test
    fun `signature cut short`() = refused(tamper(2) { it.copyOf(100) }, "ignature")

    @Test
    fun `site certificate for another host`() =
        refused(Behaviour(siteCertificateHost = "other.example"), "does not match a dNSName")

    @Test
    fun `client_id in the link differs`() = refused(Behaviour(), "does not match Request Object client_id") {
        it.replace(Regex("client_id=[^&]*"), "client_id=" + URLEncoder.encode("x509_san_dns:other.example", "UTF-8"))
    }

    @Test
    fun `response_uri on another host`() =
        refused(edit("response_uri", "https://other.example/bareproof/response/x"), "does not match untrusted")

    @Test
    fun `response_uri without HTTPS`() = refused(edit("response_uri", "http://other.example/r"), "response_uri")

    @Test
    fun `wrong audience`() = refused(edit("aud", "https://other.example"), "invalid 'aud'")

    @Test
    fun expired() = refused(number("exp", -10), "expired")

    @Test
    fun `issued in the future`() = refused(number("iat", 3600), "in the future")

    @Test
    fun `request_uri without HTTPS`() = refused(Behaviour(), "request_uri") {
        it.replace("request_uri=https", "request_uri=http")
    }

    @Test
    fun `a fact the wallet lacks is declined and nothing is spent`() {
        val other = Fact("age_over_21", "eu.europa.ec.av.1", "age_over_21")
        Session(Behaviour(facts = listOf(OVER_18, other))).use { session ->
            session.collected(OVER_18)
            val (link, request) = session.stub.ask(listOf(other))
            val ran = session.present(link)
            assertEquals(1, ran.code, ran.line)
            assertContains(ran.causes, "Unable to satisfy the request")
            assertEquals("access_denied", request.walletError)
            assertContains(ran.text("redirect_uri"), "https://${session.stub.siteHost}/done")
            assertTrue(usage(session.wallet).all { it == 0 })
        }
    }

    @Test
    fun `a redirect_uri without HTTPS is not handed on`() =
        Session(Behaviour(redirectUri = "http://evil.example/")).use { session ->
            session.collected()
            val ran = session.present(session.stub.ask().first)
            assertEquals(1, ran.code, ran.line)
            assertContains(ran.causes, "redirect_uri")
            assertEquals("null", ran.text("redirect_uri"))
            assertEquals(1, usage(session.wallet).sum(), "the answer was sent, so the credential stays used")
        }
}
