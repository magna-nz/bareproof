package bareproof.interop

import org.junit.jupiter.api.Test

/**
 * Things Multipaz 0.103.0 accepts although contract section 3 says a verifier must not.
 * Each test pins the behaviour, so an upgrade that changes it is noticed. The .NET side
 * cannot rely on this harness to find these mistakes in its own output.
 */
class LeniencyTest {
    private val issuerSigned = file(Files.ISSUER_SIGNED)
    private val response = file(Files.DEVICE_RESPONSE)

    /** Applies the same splice to the credential on its own and inside the response. */
    private fun inBoth(old: ByteArray, new: ByteArray) = mapOf(
        Files.ISSUER_SIGNED to issuerSigned.replaceOnce(old, new),
        Files.DEVICE_RESPONSE to response.replaceOnce(old, new),
    )

    @Test
    fun `an extra unprotected COSE header is accepted`() {
        // {33: cert} becomes {33: cert, 4: h'01'}. Nothing signs the unprotected header.
        val cert = cborBytes(file(Files.ISSUER_CERT))
        val one = byteArrayOf(0xa1.toByte(), 0x18, 0x21) + cert
        val two = byteArrayOf(0xa2.toByte(), 0x18, 0x21) + cert + byteArrayOf(0x04, 0x41, 0x01)
        assertPasses(checkFiles(inBoth(one, two)))
    }

    @Test
    fun `a protected header that is not shortest form is accepted`() {
        // -49 written in two bytes. Multipaz verifies over its own re-encoding of the header,
        // not over the received bytes, so the original signature still verifies.
        val long = cborBytes(byteArrayOf(0xa1.toByte(), 0x01, 0x39, 0x00, 0x30))
        val old = cborBytes(PROTECTED_ML_DSA_65)
        // The first occurrence is issuerAuth; the response's second one is deviceSignature.
        fun ByteArray.replaceAt(start: Int) = copyOfRange(0, start) + long + copyOfRange(start + old.size, size)
        val inIssuerAuth = response.replaceAt(response.indexOfBytes(old))
        assertPasses(
            checkFiles(
                mapOf(
                    Files.ISSUER_SIGNED to issuerSigned.replaceAt(issuerSigned.indexOfBytes(old)),
                    Files.DEVICE_RESPONSE to inIssuerAuth,
                )
            )
        )
        val inDeviceSignature = response.replaceAt(response.indexOfBytes(old, response.indexOfBytes(old) + 1))
        assertPasses(checkFiles(mapOf(Files.DEVICE_RESPONSE to inDeviceSignature)))
    }

    @Test
    fun `a duplicate map key is accepted and the last one wins`() {
        val withDuplicate = byteArrayOf(0xa3.toByte()) + cborText("issuerAuth") + CBOR_NULL +
            issuerSigned.copyOfRange(1, issuerSigned.size)
        assertPasses(checkFiles(mapOf(Files.ISSUER_SIGNED to withDuplicate)))
    }

    @Test
    fun `an unknown field in IssuerSigned only warns`() {
        val extra = byteArrayOf(0xa3.toByte()) + issuerSigned.copyOfRange(1, issuerSigned.size) +
            cborText("tag") + cborText("track-me")
        val results = checkFiles(mapOf(Files.ISSUER_SIGNED to extra))
        assertPasses(results)
        val warnings = results.single { it.name == "issuer-signed-wallet-validation" }.warnings
        check(warnings.any { it.contains("unexpected keys: tag") }) { warnings }
    }

    @Test
    fun `an unknown field in the DeviceResponse is ignored silently`() {
        val extra = byteArrayOf(0xa4.toByte()) + response.copyOfRange(1, response.size) +
            cborText("tag") + cborText("track-me")
        assertPasses(checkFiles(mapOf(Files.DEVICE_RESPONSE to extra)))
    }

    @Test
    fun `a device signature payload that is not null is accepted by multipaz and caught by the harness`() {
        // `{}, null, bstr(3309)` with null turned into undefined, or into text.
        val before = byteArrayOf(0xa0.toByte())
        val signature = cborBytes(deviceSignature().signature)
        for (payload in listOf(byteArrayOf(0xf7.toByte()), cborText("x"))) {
            val changed = response.replaceOnce(before + CBOR_NULL + signature, before + payload + signature)
            val results = checkFiles(mapOf(Files.DEVICE_RESPONSE to changed))
            assertFails(results, "device-response-cose")
            results.assertReason("device-response-cose", "payload is not null")
        }
    }

    @Test
    fun `a DeviceResponse version other than 1_0 is accepted by multipaz and caught by the harness`() {
        // The first "version" is the response's own; the MSO further in has one too.
        val old = cborText("version") + cborText("1.0")
        val start = response.indexOfBytes(old)
        val changed = response.copyOfRange(0, start) + cborText("version") + cborText("0.0") +
            response.copyOfRange(start + old.size, response.size)
        val results = checkFiles(mapOf(Files.DEVICE_RESPONSE to changed))
        assertFails(results, "device-response-credential")
        results.assertReason("device-response-credential", "version is '0.0'")
    }

    /**
     * The order contract section 3 writes, which is not the order Multipaz writes: nameSpaces
     * before issuerAuth, and nameSpaces before deviceAuth. .NET's output must be accepted.
     */
    @Test
    fun `the contract's key order is accepted`() {
        fun reorderMap(bytes: ByteArray, firstKey: String, secondKey: String, end: Int): ByteArray {
            val first = bytes.indexOfBytes(cborText(firstKey))
            val second = bytes.indexOfBytes(cborText(secondKey), first + 1)
            check(first >= 0 && second > first) { "$firstKey before $secondKey not found" }
            return bytes.copyOfRange(0, first) + bytes.copyOfRange(second, end) +
                bytes.copyOfRange(first, second) + bytes.copyOfRange(end, bytes.size)
        }
        // issuerSigned ends where the key "deviceSigned" begins; deviceSigned ends the file.
        val signedEnd = response.indexOfBytes(cborText("deviceSigned"))
        var reordered = reorderMap(response, "issuerAuth", "nameSpaces", signedEnd)
        val device = reordered.indexOfBytes(cborText("deviceSigned"))
        val tail = reorderMap(reordered.copyOfRange(device, reordered.size), "deviceAuth", "nameSpaces", reordered.size - device)
        reordered = reordered.copyOfRange(0, device) + tail
        check(!reordered.contentEquals(response))
        check(reordered.indexOfBytes(cborText("nameSpaces")) < reordered.indexOfBytes(cborText("issuerAuth")))
        assertPasses(checkFiles(mapOf(Files.DEVICE_RESPONSE to reordered)))
    }
}
