package bareproof.interop

import bareproof.interop.stub.Behaviour
import bareproof.interop.stub.Fact
import bareproof.interop.stub.OVER_18
import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.multipaz.crypto.Algorithm
import org.multipaz.document.buildDocumentStore
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage

private val MEMBER = Fact("member_v1", "example.club.facts.1", "member_v1")

/** An app that deletes each credential before its answer leaves, which Multipaz does not do by itself. */
class SingleUseTest {
    private fun Session.once(link: String): Ran = present(link, stub.options + "--single-use")

    private fun Session.provesOnce(vararg facts: Fact): List<String> {
        val (link, request) = stub.ask(facts.toList())
        val ran = once(link)
        assertEquals(0, ran.code, ran.line + stub.refusals)
        assertEquals(facts.toList(), request.proved, ran.line + stub.refusals)
        return request.deviceKeys
    }

    private fun keyNames(wallet: File): List<String> = runBlocking {
        withWallet(wallet, create = false) { held ->
            held.store.listDocuments().flatMap { it.getCertifiedCredentials() }.map { (it as KeyBoundMdocCredential).alias }
        }
    }

    /** What is on disk now, read past the lock that the wallet holds while it presents. */
    private fun onDisk(wallet: File): List<Int> = runBlocking {
        val storage = EphemeralStorage.deserialize(ByteString(File(wallet, "wallet.cbor").readBytes()))
        val repository = SecureAreaRepository.Builder().add(SoftwareSecureArea.create(storage)).build()
        buildDocumentStore(storage, repository) {}.listDocuments().flatMap { it.getCertifiedCredentials() }.map { it.usageCount }
    }

    @Test
    fun `after five uses the sixth request gets no proof`() = Session().use { session ->
        session.collected()
        assertEquals(5, List(5) { session.provesOnce(OVER_18).single() }.toSet().size)
        assertEquals(emptyList<Int>(), usage(session.wallet))
        val (link, request) = session.stub.ask()
        val ran = session.once(link)
        assertEquals(1, ran.code, ran.line)
        assertEquals("access_denied", request.walletError)
        assertNull(request.vpToken)
    }

    @Test
    fun `the credential is gone from disk when the answer arrives`() {
        lateinit var session: Session
        var seen: List<Int>? = null
        session = Session(Behaviour(onAnswer = { seen = onDisk(session.wallet) }))
        session.use {
            session.collected()
            session.provesOnce(OVER_18)
            assertEquals(List(4) { 0 }, seen)
        }
    }

    @Test
    fun `the key is deleted as well as the credential`(): Unit = Session().use { session ->
        session.collected()
        val before = keyNames(session.wallet)
        session.provesOnce(OVER_18)
        val gone = (before - keyNames(session.wallet).toSet()).single()
        runBlocking {
            withWallet(session.wallet, create = false) { held ->
                assertEquals(Algorithm.ML_DSA_65, held.secureArea.getKeyInfo(before.first { it != gone }).algorithm)
                assertThrows<IllegalArgumentException> { runBlocking { held.secureArea.getKeyInfo(gone) } }
            }
        }
    }

    @Test
    fun `it stays deleted when the reply is lost`() =
        Session(Behaviour(onAnswer = { error("The reply is lost.") })).use { session ->
            session.collected()
            assertEquals(1, session.once(session.stub.ask().first).code)
            assertEquals(List(4) { 0 }, usage(session.wallet))
        }

    @Test
    fun `nothing is sent when the deletion fails`() = Session().use { session ->
        session.collected()
        val (link, _) = session.stub.ask()
        Engine(Net(mapOf(session.stub.siteHost to session.stub.port), session.stub.ca)).use { engine ->
            val result = runBlocking {
                withWallet(session.wallet, create = false) { answer(link, it, BeforePost(engine) { error("The disk is full.") }) }
            }
            assertContains(result.toString(), "The disk is full.")
        }
        assertEquals(emptyList<Map<String, String>>(), session.stub.answerForms.toList())
    }

    /** What a crash between Multipaz's count and the deletion leaves behind. */
    @Test
    fun `one that was counted but not deleted is never presented`() = Session().use { session ->
        session.collected()
        val used = List(5) { session.stub.ask().also { session.proves(it, OVER_18) }.second.deviceKeys.single() }
        assertEquals(List(5) { 1 }, usage(session.wallet))
        val (link, request) = session.stub.ask()
        assertEquals(1, session.once(link).code)
        assertNull(request.vpToken)
        assertEquals(5, used.toSet().size)
        assertEquals(emptyList<Int>(), usage(session.wallet))
    }

    @Test
    fun `several facts each lose one credential`() = Session(Behaviour(facts = listOf(OVER_18, MEMBER))).use { session ->
        session.collected(OVER_18)
        session.collected(MEMBER)
        assertEquals(2, session.provesOnce(OVER_18, MEMBER).toSet().size)
        assertEquals(List(8) { 0 }, usage(session.wallet))
    }

    @Test
    fun `a refused request deletes nothing`() =
        Session(Behaviour(siteCertificateHost = "other.example")).use { session ->
            session.collected()
            assertEquals(1, session.once(session.stub.ask().first).code)
            assertEquals(List(5) { 0 }, usage(session.wallet))
        }

    @Test
    fun `a refill replaces what was deleted, even when nothing is left`() =
        Session(Behaviour(refreshTokens = true)).use { session ->
            session.collected()
            val before = List(2) { session.provesOnce(OVER_18).single() }
            assertEquals("2", session.refill().text("fetched"))
            val after = List(5) { session.provesOnce(OVER_18).single() }
            assertEquals("5", session.refill().text("fetched"))
            val last = session.provesOnce(OVER_18)
            assertTrue((before + after + last).toSet().size == 8)
        }

    @Test
    fun `the option is only for presenting`() {
        assertEquals(2, cli("refill", "somewhere", "--single-use").code)
    }
}
