package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.OVER_18
import bareproof.interop.stub.Stub
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** HTTPS stays on: certificates are checked, names are checked and redirects are not followed. */
class TlsTest {
    private fun List<String>.without(flag: String): List<String> =
        chunked(2).filter { it[0] != flag }.flatten()

    private fun Session.refusedByTls(ran: Ran, reason: String) {
        assertEquals(1, ran.code, ran.line)
        assertContains(ran.causes, "javax.net.ssl")
        assertContains(ran.causes, reason)
        assertEquals(emptyList<String>(), stub.requests.toList(), "a request got through")
    }

    @Test
    fun `collect refuses a certificate for another host`() =
        Session(Behaviour(tlsHost = "other.example")).use { it.refusedByTls(it.collect(), "No subject alternative DNS name") }

    @Test
    fun `collect refuses a certificate it was not given`() =
        Session().use { it.refusedByTls(it.collect(options = it.stub.options.without("--ca")), "unable to find valid certification path") }

    @Test
    fun `collect refuses when given another server's certificate`() = Session().use { session ->
        Stub().use { other ->
            val options = session.stub.options.without("--ca") + listOf("--ca", other.ca.path)
            session.refusedByTls(session.collect(options = options), "unable to find valid certification path")
        }
    }

    @Test
    fun `present refuses an untrusted certificate and spends nothing`() = Session().use { session ->
        session.collected()
        val before = session.stub.requests.size
        val (link, request) = session.stub.ask()
        val ran = session.present(link, session.stub.options.without("--ca"))
        assertEquals(1, ran.code, ran.line)
        assertContains(ran.causes, "unable to find valid certification path")
        assertEquals(before, session.stub.requests.size)
        assertTrue(request.proved == null && usage(session.wallet).all { it == 0 })
    }

    @Test
    fun `without --connect a made-up host is not reached`() = Session().use { session ->
        val ran = session.collect(options = session.stub.options.without("--connect"))
        assertEquals(1, ran.code, ran.line)
        assertEquals(emptyList<String>(), session.stub.requests.toList())
    }

    @Test
    fun `collect follows no redirect`() {
        for (path in listOf("/.well-known/openid-credential-issuer", "/token", "/nonce", "/credential")) {
            Session(Behaviour(redirects = setOf(path))).use { session ->
                val ran = session.collect()
                assertEquals(1, ran.code, "$path ${ran.line}")
                assertTrue(session.stub.requests.none { it.endsWith("/moved") }) { "$path ${session.stub.requests}" }
            }
        }
    }

    @Test
    fun `present follows no redirect`() {
        for (path in listOf("/bareproof/request/", "/bareproof/response/")) {
            Session(Behaviour(redirects = setOf(path))).use { session ->
                session.collected()
                val (link, request) = session.stub.ask(listOf(OVER_18))
                val ran = session.present(link)
                assertEquals(1, ran.code, "$path ${ran.line}")
                assertTrue(session.stub.requests.none { it.endsWith("/moved") }) { "$path ${session.stub.requests}" }
                assertTrue(request.proved == null)
            }
        }
    }
}
