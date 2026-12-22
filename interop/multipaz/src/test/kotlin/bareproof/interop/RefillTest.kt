package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.OVER_18
import java.util.concurrent.Executors
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/** Batches, refresh tokens and the use of each credential. */
class RefillTest {
    private fun Session.deviceKeys(times: Int): List<String> = List(times) {
        val asked = stub.ask()
        proves(asked, OVER_18)
        asked.second.deviceKeys.single()
    }

    @Test
    fun `a refill replaces the used credentials with the refresh token`() =
        Session(Behaviour(refreshTokens = true)).use { session ->
            assertEquals("true", session.collected().text("refreshToken"))
            val before = session.deviceKeys(2)
            val ran = session.refill()
            assertEquals(0, ran.code, ran.line + session.stub.refusals)
            assertEquals("2", ran.text("fetched"))
            assertEquals(List(5) { 0 }, usage(session.wallet))
            assertEquals("refresh_token", session.stub.tokenForms.last()["grant_type"])
            assertEquals(setOf("credential_configuration_id", "proofs"), session.stub.credentialBodies.last().keys)
            assertEquals(5, session.deviceKeys(5).toSet().minus(before.toSet()).size)
        }

    @Test
    fun `nothing used means nothing fetched and the issuer is not asked`() =
        Session(Behaviour(refreshTokens = true)).use { session ->
            session.collected()
            val before = session.stub.requests.count { it == "POST /token" }
            assertEquals("0", session.refill().text("fetched"))
            assertEquals(before, session.stub.requests.count { it == "POST /token" })
        }

    @Test
    fun `a revoked refresh token fails and keeps the credentials`() =
        Session(Behaviour(refreshTokens = true)).use { session ->
            session.collected()
            session.deviceKeys(1)
            session.stub.revokeRefreshTokens()
            val ran = session.refill()
            assertEquals(1, ran.code, ran.line)
            assertContains(ran.text("error"), "Refresh token (seed credential) rejected")
            assertEquals(listOf(0, 0, 0, 0, 1), usage(session.wallet).sorted())
        }

    @Test
    fun `without a refresh token there is nothing to refill`() = Session().use { session ->
        assertEquals("false", session.collected().text("refreshToken"))
        assertContains(session.refill().text("error"), "No document in this wallet has a refresh token")
    }

    @Test
    fun `the batch is at most five and follows a smaller batch_size`() {
        for ((offered, expected) in listOf(20 to "5", 3 to "3", 1 to "1")) {
            Session(Behaviour(batchSize = offered)).use { assertEquals(expected, it.collected().text("credentialCount")) }
        }
    }

    /** SPEC.md section 7 says a wallet never falls back to a used credential. Multipaz does. */
    @Test
    fun `after five uses Multipaz presents a used credential again`() = Session().use { session ->
        session.collected()
        val keys = session.deviceKeys(6)
        assertEquals(5, keys.toSet().size)
        assertEquals(keys.first(), keys.last())
        assertEquals(listOf(1, 1, 1, 1, 2), usage(session.wallet).sorted())
    }

    @Test
    fun `presentations in parallel on one wallet use different credentials`() = Session().use { session ->
        session.collected()
        val asked = List(5) { session.stub.ask() }
        val pool = Executors.newFixedThreadPool(5)
        try {
            val codes = asked.map { (link, _) -> pool.submit<Int> { session.present(link).code } }.map { it.get() }
            assertEquals(List(5) { 0 }, codes)
        } finally {
            pool.shutdownNow()
        }
        assertEquals(5, asked.flatMap { it.second.deviceKeys }.toSet().size)
        assertEquals(List(5) { 1 }, usage(session.wallet))
    }
}
