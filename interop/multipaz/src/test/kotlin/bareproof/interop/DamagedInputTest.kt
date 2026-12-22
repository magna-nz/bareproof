package bareproof.interop

import kotlin.random.Random
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

private val BINARY_FILES = listOf(
    Files.ISSUER_SIGNED,
    Files.DEVICE_RESPONSE,
    Files.ISSUER_CERT,
    Files.DEVICE_PUBLIC,
    Files.SESSION_TRANSCRIPT,
)

/** The checks that read each file. At least the first must fail when the file is damaged. */
private val MAIN_CHECK = mapOf(
    Files.ISSUER_SIGNED to "issuer-signed-wallet-validation",
    Files.DEVICE_RESPONSE to "device-response-verification",
    Files.ISSUER_CERT to "certificate-self-signature",
    Files.DEVICE_PUBLIC to "issuer-signed-wallet-validation",
    Files.SESSION_TRANSCRIPT to "device-response-verification",
)

class DamagedInputTest {
    private fun assertRejected(name: String, bytes: ByteArray, label: String) {
        val results = checkFiles(mapOf(name to bytes))
        assertEquals(ALL_CHECKS, results.map { it.name })
        assertTrue(MAIN_CHECK.getValue(name) in results.failed()) { "$name $label: ${results.failed()}" }
    }

    /** 0, 1, size - 1 and at least 20 lengths spread evenly between. */
    private fun cuts(size: Int): List<Int> =
        (listOf(0, 1, 2, size - 2, size - 1) + (1..24).map { size * it / 25 }).distinct().sorted()

    @Test
    fun `every file truncated at twenty or more points is rejected`() {
        for (name in BINARY_FILES) {
            val bytes = file(name)
            val cuts = cuts(bytes.size)
            assertTrue(cuts.size >= 20, "$name: ${cuts.size}")
            for (cut in cuts) assertRejected(name, bytes.copyOf(cut), "cut to $cut")
        }
        val case = file(Files.CASE)
        // The last byte is the final newline; losing only that leaves valid JSON.
        for (cut in cuts(case.size - 1)) {
            val results = checkFiles(mapOf(Files.CASE to case.copyOf(cut)))
            assertEquals(listOf("case-file"), results.map { it.name }, "cut to $cut")
            assertTrue(!results[0].passed)
        }
    }

    @Test
    fun `extra bytes after the end are rejected`() {
        for (name in BINARY_FILES) {
            for (extra in listOf(byteArrayOf(0), byteArrayOf(0xf6.toByte()), file(name))) {
                assertRejected(name, file(name) + extra, "plus ${extra.size}")
            }
        }
    }

    @Test
    fun `random data is rejected`() {
        val random = Random(20261222)
        for (name in BINARY_FILES) {
            repeat(50) {
                assertRejected(name, random.nextBytes(random.nextInt(0, 200)), "random")
            }
            assertRejected(name, random.nextBytes(file(name).size), "random, full size")
        }
    }

    @Test
    fun `wrong CBOR types and deep nesting are rejected without crashing`() {
        val values = listOf(
            byteArrayOf(0x00),
            byteArrayOf(0x80.toByte()),
            byteArrayOf(0xa0.toByte()),
            CBOR_NULL,
            cborText("x"),
            ByteArray(100_000) { 0x81.toByte() } + byteArrayOf(0),
        )
        for (name in listOf(Files.ISSUER_SIGNED, Files.DEVICE_RESPONSE, Files.SESSION_TRANSCRIPT)) {
            for (value in values) assertRejected(name, value, "value of ${value.size}")
        }
    }

    /**
     * Changes one bit at every byte position of every binary file, a different bit from one
     * position to the next, and lists any change that no check notices.
     */
    @Test
    fun `a changed bit at every byte of every file is noticed`() {
        for (name in BINARY_FILES) {
            val bytes = file(name)
            val unnoticed = java.util.stream.IntStream.range(0, bytes.size).parallel()
                .filter { checkFiles(mapOf(name to bytes.flipBit(it, it % 8))).failed().isEmpty() }
                .sorted().toArray().toList()
            println("bit flips in $name: ${bytes.size} tried, ${unnoticed.size} unnoticed $unnoticed")
            assertEquals(emptyList<Int>(), unnoticed, name)
        }
    }
}
