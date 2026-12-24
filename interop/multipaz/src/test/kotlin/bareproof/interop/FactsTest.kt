package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.Fact
import bareproof.interop.stub.OVER_18
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

private val LOCAL = Fact("local_adult_v1", "example.city.facts.1", "local_adult_v1")
private val RESIDENT = Fact("resident_v1", "example.city.facts.1", "resident_v1")
private val MEMBER = Fact("member_v1", "example.club.facts.1", "member_v1")
private val ALL = Behaviour(facts = listOf(OVER_18, LOCAL, RESIDENT, MEMBER))

/** Custom document types, several facts in one request and `credential_sets`. */
class FactsTest {
    @Test
    fun `a custom document type collects and presents`(): Unit = Session(ALL).use { session ->
        val ran = session.collected(LOCAL)
        assertEquals("example.city.facts.1", ran.text("docType"))
        assertContains(ran.json["claims"].toString(), """{"example.city.facts.1":{"local_adult_v1":true}}""")
        session.proves(session.stub.ask(listOf(LOCAL)), LOCAL)
    }

    @Test
    fun `two facts of one document type stay apart`(): Unit = Session(ALL).use { session ->
        session.collected(LOCAL)
        session.collected(RESIDENT)
        session.proves(session.stub.ask(listOf(RESIDENT)), RESIDENT)
        session.proves(session.stub.ask(listOf(LOCAL)), LOCAL)
        session.proves(session.stub.ask(listOf(LOCAL, RESIDENT)), LOCAL, RESIDENT)
    }

    @Test
    fun `all of several facts`() = Session(ALL).use { session ->
        session.collected(OVER_18)
        session.collected(MEMBER)
        val asked = session.stub.ask(listOf(OVER_18, MEMBER))
        val ran = session.proves(asked, OVER_18, MEMBER)
        assertEquals("2", ran.text("documentsPresented"))
        assertEquals(2, asked.second.deviceKeys.toSet().size)
    }

    @Test
    fun `credential_sets picks the group the wallet can satisfy`(): Unit = Session(ALL).use { session ->
        session.collected(MEMBER)
        session.proves(session.stub.ask(listOf(OVER_18, LOCAL), listOf(MEMBER)), MEMBER)
    }

    @Test
    fun `credential_sets takes the first group when both can be satisfied`() = Session(ALL).use { session ->
        session.collected(OVER_18)
        session.collected(MEMBER)
        session.proves(session.stub.ask(listOf(OVER_18), listOf(MEMBER)), OVER_18)
        session.proves(session.stub.ask(listOf(MEMBER), listOf(OVER_18)), MEMBER)
        assertEquals(2, usage(session.wallet).sum(), "only what was sent is spent")
    }

    @Test
    fun `half a group is not enough`() = Session(ALL).use { session ->
        session.collected(OVER_18)
        val (link, request) = session.stub.ask(listOf(OVER_18, LOCAL), listOf(MEMBER))
        val ran = session.present(link)
        assertEquals(1, ran.code, ran.line)
        assertEquals("access_denied", request.walletError)
        assertTrue(usage(session.wallet).all { it == 0 })
    }
}
