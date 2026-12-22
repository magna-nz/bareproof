package bareproof.interop

import java.io.File
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cose.CoseSign1

/** One `produce` run shared by all tests; each test works on its own copy of the files. */
val produced: Produced by lazy { runBlocking { produce() } }

/** All eleven checks, in the order `check` prints them. */
val ALL_CHECKS = listOf(
    "certificate-self-signature",
    "certificate-algorithm",
    "issuer-signed-wallet-validation",
    "issuer-signed-cose",
    "issuer-signed-certificate",
    "issuer-signed-case",
    "session-transcript",
    "device-response-verification",
    "device-response-cose",
    "device-response-certificate",
    "device-response-credential",
)

fun checkFiles(
    changes: Map<String, ByteArray?> = emptyMap(),
    base: Map<String, ByteArray> = produced.files,
    at: kotlin.time.Instant? = null,
): List<CheckResult> {
    val dir = kotlin.io.path.createTempDirectory("harness").toFile()
    try {
        for ((name, bytes) in base + changes) if (bytes != null) File(dir, name).writeBytes(bytes)
        return runBlocking { check(dir, at) }
    } finally {
        dir.deleteRecursively()
    }
}

fun List<CheckResult>.failed() = filter { !it.passed }.map { it.name }.toSet()

fun assertPasses(results: List<CheckResult>) {
    assertEquals(ALL_CHECKS, results.map { it.name })
    assertEquals(emptySet<String>(), results.failed(), results.joinToString("\n") { it.toJsonLine() })
}

/** Exactly these checks fail, and every other one still passes. */
fun assertFails(results: List<CheckResult>, vararg names: String) {
    assertEquals(ALL_CHECKS, results.map { it.name })
    assertEquals(names.toSet(), results.failed(), results.joinToString("\n") { it.toJsonLine() })
}

fun List<CheckResult>.assertReason(name: String, text: String) {
    val result = single { it.name == name }
    assertTrue(!result.passed && result.message.contains(text)) {
        "expected '$name' to fail with '$text', got: ${result.toJsonLine()}"
    }
}

fun file(name: String): ByteArray = produced.files.getValue(name)

fun ByteArray.indexOfBytes(part: ByteArray, from: Int = 0): Int =
    (from..size - part.size).firstOrNull { i -> part.indices.all { this[i + it] == part[it] } } ?: -1

/** Replaces the one occurrence of [old]; fails the test if there is not exactly one. */
fun ByteArray.replaceOnce(old: ByteArray, new: ByteArray): ByteArray {
    val start = indexOfBytes(old)
    assertTrue(start >= 0) { "bytes to replace were not found" }
    assertEquals(-1, indexOfBytes(old, start + 1), "bytes to replace occur twice")
    return copyOfRange(0, start) + new + copyOfRange(start + old.size, size)
}

fun ByteArray.flipBit(index: Int, bit: Int = 0) = copyOf().also { it[index] = (it[index].toInt() xor (1 shl bit)).toByte() }

fun ascii(text: String) = text.encodeToByteArray()

fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

fun issuerAuth(): CoseSign1 = Cbor.decode(file(Files.ISSUER_SIGNED))["issuerAuth"].asCoseSign1

fun presentedDocument(): DataItem = Cbor.decode(file(Files.DEVICE_RESPONSE))["documents"].asArray[0]

fun deviceSignature(): CoseSign1 =
    presentedDocument()["deviceSigned"]["deviceAuth"]["deviceSignature"].asCoseSign1

/** CBOR head for major type [major] with argument [n], shortest form. Independent of Multipaz. */
fun cborHead(major: Int, n: Int): ByteArray {
    val m = major shl 5
    return when {
        n < 24 -> byteArrayOf((m or n).toByte())
        n < 256 -> byteArrayOf((m or 24).toByte(), n.toByte())
        n < 65536 -> byteArrayOf((m or 25).toByte(), (n shr 8).toByte(), n.toByte())
        else -> byteArrayOf((m or 26).toByte(), (n shr 24).toByte(), (n shr 16).toByte(), (n shr 8).toByte(), n.toByte())
    }
}

fun cborBytes(b: ByteArray) = cborHead(2, b.size) + b
fun cborText(s: String) = cborHead(3, ascii(s).size) + ascii(s)
fun cborArray(vararg items: ByteArray) = items.fold(cborHead(4, items.size)) { a, b -> a + b }
val CBOR_NULL = byteArrayOf(0xf6.toByte())

/** `["Signature1", protected, h'', payload]` as contract section 3 writes it. */
fun sigStructure(protectedHeader: ByteArray, payload: ByteArray) =
    cborArray(cborText("Signature1"), cborBytes(protectedHeader), cborBytes(ByteArray(0)), cborBytes(payload))

/** The protected header `{1: -49}`. */
val PROTECTED_ML_DSA_65 = byteArrayOf(0xa1.toByte(), 0x01, 0x38, 0x30)

fun issuerToBeSigned() = sigStructure(PROTECTED_ML_DSA_65, issuerAuth().payload!!)

fun deviceAuthenticationBytes(): ByteArray {
    val inner = cborArray(
        cborText("DeviceAuthentication"),
        file(Files.SESSION_TRANSCRIPT),
        cborText("eu.europa.ec.av.1"),
        byteArrayOf(0xd8.toByte(), 0x18) + cborBytes(byteArrayOf(0xa0.toByte())),
    )
    return byteArrayOf(0xd8.toByte(), 0x18) + cborBytes(inner)
}

fun deviceToBeSigned() = sigStructure(PROTECTED_ML_DSA_65, deviceAuthenticationBytes())
