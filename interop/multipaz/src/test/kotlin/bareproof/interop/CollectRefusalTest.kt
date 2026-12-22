package bareproof.interop

import bareproof.interop.stub.Behaviour
import java.io.File
import kotlin.random.Random
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout

// A refused code must end the run; without the harness's check Multipaz asks for it again for ever.
@Timeout(120)
class CollectRefusalTest {
    private fun documents(wallet: File): Int = runBlocking {
        withWallet(wallet, create = false) { it.store.listDocuments().size }
    }

    private fun Session.refused(ran: Ran, error: String) {
        assertEquals(1, ran.code, ran.line + stub.refusals)
        assertContains(ran.text("error"), error)
        assertEquals("false", ran.text("ok"))
        assertEquals(0, documents(wallet), "a document was left behind")
    }

    @Test
    fun `wrong tx_code is refused and tried once`() = Session().use { session ->
        session.refused(session.collect(txCode = "00000000"), "refused the transaction code")
        assertEquals(1, session.stub.tokenForms.map { it["tx_code"] }.distinct().size)
        assertTrue(session.stub.requests.none { it == "POST /credential" })
        assertTrue(session.stub.refusals.all { it == "invalid_grant: wrong tx_code" }) { "${session.stub.refusals}" }
        // The DPoP nonce retry is not involved, so one wrong entry costs one of the issuer's three.
        assertEquals(1, session.stub.tokenForms.size)
    }

    @Test
    fun `missing tx_code is reported without asking the issuer`() = Session().use { session ->
        session.refused(session.collect(txCode = null), "pass --tx-code")
        assertEquals(0, session.stub.tokenForms.size)
    }

    @Test
    fun `an offer works once`() = Session().use { session ->
        val offer = session.stub.offer()
        assertEquals(0, session.collect(offer).code)
        val again = session.collect(offer)
        assertEquals(1, again.code, again.line)
        assertEquals(1, documents(session.wallet), "the first document must survive the second failure")
    }

    @Test
    fun `an offer without tx_code needs none`() = Session(Behaviour(txCode = null)).use { session ->
        assertEquals("5", session.collected().text("credentialCount"))
    }

    private fun noCredential(behaviour: Behaviour, reason: String) = Session(behaviour).use { session ->
        val ran = session.collect()
        session.refused(ran, reason)
        assertTrue(session.stub.requests.none { it == "POST /credential" }) { "${session.stub.requests}" }
    }

    @Test
    fun `only ES256 proofs offered`() =
        noCredential(Behaviour(proofAlgorithms = listOf("ES256")), "No supported signing algorithm")

    @Test
    fun `only ES256 DPoP offered`() =
        noCredential(Behaviour(dpopAlgorithms = listOf("ES256")), "No supported signing algorithm")

    @Test
    fun `no proof algorithm list does not become P-256`() =
        noCredential(Behaviour(proofAlgorithms = null), "Refusing to make a ESP256 key")

    @Test
    fun `no DPoP algorithm list does not become P-256`() =
        noCredential(Behaviour(dpopAlgorithms = null), "Refusing to make a ESP256 key")

    @Test
    fun `bad offers are reported`() = Session().use { session ->
        for (offer in listOf("", "openid-credential-offer://?credential_offer=%7B", "not a link")) {
            val ran = session.collect(offer)
            assertEquals(1, ran.code, ran.line)
        }
        assertEquals(emptyList<String>(), session.stub.requests.toList())
    }

    @Test
    fun `a damaged wallet is reported and not overwritten`() = Session().use { session ->
        session.collected()
        val file = File(session.wallet, "wallet.cbor")
        val good = file.readBytes()
        val random = Random(1)
        val damaged = listOf(good.copyOf(good.size / 2), good + byteArrayOf(1, 2, 3), random.nextBytes(500))
        for (bytes in damaged) {
            file.writeBytes(bytes)
            val ran = session.present(session.stub.ask().first)
            assertEquals(1, ran.code, ran.line)
            assertTrue(file.readBytes().contentEquals(bytes))
        }
    }

    @Test
    fun `the wallet is written back when the work on it fails`() = Session().use { session ->
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                withWallet(session.wallet, create = true) { wallet ->
                    wallet.store.createDocument(displayName = "half done")
                    error("stopped")
                }
            }
        }
        assertEquals(1, documents(session.wallet))
    }

    @Test
    fun `present needs a wallet`() = Session().use { session ->
        val ran = session.present(session.stub.ask().first)
        assertEquals(1, ran.code)
        assertContains(ran.text("error"), "No wallet in")
    }

    @Test
    fun `wrong arguments give usage`() {
        val wrong = listOf(
            listOf("collect", "offer"),
            listOf("present", "link", "dir", "--tx-code", "1"),
            listOf("collect", "offer", "dir", "--tx-code"),
            listOf("collect", "offer", "dir", "--connect", "host"),
            listOf("collect", "offer", "dir", "--connect", "host=0"),
            listOf("collect", "offer", "dir", "--connect", "a=1", "--connect", "A=2"),
            listOf("collect", "offer", "dir", "--insecure", "yes"),
            listOf("refill"),
        )
        for (args in wrong) assertEquals(2, cli(*args.toTypedArray()).code, "$args")
    }
}
