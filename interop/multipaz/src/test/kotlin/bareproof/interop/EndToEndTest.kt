package bareproof.interop

import bareproof.interop.stub.OVER_18
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class EndToEndTest {
    @Test
    fun `collect then present proves the fact`() = Session().use { session ->
        val collected = session.collected()
        println(collected.line)
        assertEquals("5", collected.text("credentialCount"))
        val presented = session.proves(session.stub.ask(), OVER_18)
        println(presented.line)
        assertContains(presented.text("redirect_uri"), "https://${session.stub.siteHost}/done#response_code=")
        assertEquals(emptyList<String>(), session.stub.refusals.toList())
    }
}
