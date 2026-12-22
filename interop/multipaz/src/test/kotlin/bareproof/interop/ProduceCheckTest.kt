package bareproof.interop

import java.io.File
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class ProduceCheckTest {
    private fun cli(vararg args: String): Pair<Int, List<String>> {
        val lines = mutableListOf<String>()
        val code = runCli(arrayOf(*args)) { lines.add(it) }
        return code to lines
    }

    @Test
    fun `produce then check passes all checks through the command line`() {
        val dir = kotlin.io.path.createTempDirectory("harness").toFile()
        try {
            assertEquals(0, cli("produce", dir.path).first)
            assertEquals(Files.ALL.toSet(), dir.list()!!.toSet())
            val (code, lines) = cli("check", dir.path)
            assertEquals(0, code, lines.joinToString("\n"))
            val json = lines.map { Json.parseToJsonElement(it).jsonObject }
            assertEquals(ALL_CHECKS, json.map { it.getValue("name").jsonPrimitive.content })
            for (line in json) {
                assertEquals("pass", line.getValue("result").jsonPrimitive.content)
                assertTrue(line.keys.containsAll(listOf("source", "message", "warnings", "at")))
                assertEquals("[]", line.getValue("warnings").toString())
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `exit code is 1 when a check fails and 2 for wrong arguments`() {
        val dir = kotlin.io.path.createTempDirectory("harness").toFile()
        try {
            val (code, lines) = cli("check", dir.path)
            assertEquals(1, code)
            assertTrue(lines.single().contains("\"name\":\"case-file\""))
            assertEquals(2, cli().first)
            assertEquals(2, cli("check").first)
            assertEquals(2, cli("produce", "a", "b").first)
            assertEquals(2, cli("check", dir.path, "--at", "yesterday").first)
            assertEquals(2, cli("verify", dir.path).first)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `the committed samples pass and are what produce writes`() {
        val samples = Files.ALL.associateWith { File("samples", it).readBytes() }
        assertPasses(checkFiles(base = samples))
        for (name in Files.ALL) assertArrayEquals(file(name), samples.getValue(name), name)
    }

    /**
     * Multipaz passes BouncyCastle no randomness, so its ML-DSA signatures are the deterministic
     * variant and a second run is byte for byte the same. Other signers need not be.
     */
    @Test
    fun `two runs give identical files`() {
        val other = runBlocking { produce() }
        for (name in Files.ALL) assertArrayEquals(file(name), other.files.getValue(name), name)
    }

    @Test
    fun `multipaz session transcript matches a hand encoding of contract section 3`() {
        val case = Case.SAMPLE
        val info = cborArray(cborText(case.clientId), cborText(case.nonce), CBOR_NULL, cborText(case.responseUri))
        val expected = cborArray(
            CBOR_NULL,
            CBOR_NULL,
            cborArray(cborText("OpenID4VPHandover"), cborBytes(sha256(info))),
        )
        assertArrayEquals(expected, file(Files.SESSION_TRANSCRIPT))
    }
}
