package bareproof.interop

import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.multipaz.cbor.Cbor
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.X509Cert
import kotlinx.io.bytestring.ByteString

/** Each rejection the task names, checked for which check fails and why. */
class TamperTest {
    private val issuerSigned = file(Files.ISSUER_SIGNED)
    private val response = file(Files.DEVICE_RESPONSE)

    /** A copy of [name] with one bit changed [offset] bytes into the part of it equal to [part]. */
    private fun flipIn(name: String, part: ByteArray, offset: Int = part.size / 2): Pair<String, ByteArray> {
        val bytes = file(name)
        val start = bytes.indexOfBytes(part)
        assertTrue(start >= 0)
        return name to bytes.flipBit(start + offset)
    }

    private fun itemRandom(): ByteArray =
        Cbor.decode(issuerSigned)["nameSpaces"]["eu.europa.ec.av.1"].asArray[0]
            .asTaggedEncodedCbor["random"].asBstr

    @Test
    fun `changed bit in the issuer signature`() {
        var results = checkFiles(mapOf(flipIn(Files.ISSUER_SIGNED, issuerAuth().signature)))
        assertFails(results, "issuer-signed-wallet-validation", "device-response-credential")
        results.assertReason("issuer-signed-wallet-validation", "Signature on MSO failed to verify")

        results = checkFiles(mapOf(flipIn(Files.DEVICE_RESPONSE, issuerAuth().signature)))
        assertFails(results, "device-response-verification", "device-response-credential")
        results.assertReason("device-response-verification", "Signature on MSO failed to verify")
    }

    @Test
    fun `changed bit in the device signature`() {
        val results = checkFiles(mapOf(flipIn(Files.DEVICE_RESPONSE, deviceSignature().signature)))
        assertFails(results, "device-response-verification")
        results.assertReason("device-response-verification", "Device authentication signature failed to verify")
    }

    @Test
    fun `changed bit in the item`() {
        var results = checkFiles(mapOf(flipIn(Files.ISSUER_SIGNED, itemRandom())))
        assertFails(results, "issuer-signed-wallet-validation", "device-response-credential")
        results.assertReason("issuer-signed-wallet-validation", "Digest mismatch")

        results = checkFiles(mapOf(flipIn(Files.DEVICE_RESPONSE, itemRandom())))
        assertFails(results, "device-response-verification", "device-response-credential")
        results.assertReason("device-response-verification", "Digest mismatch")

        // The value true (0xf5) to false (0xf4): a changed claim.
        val value = ascii("elementValue")
        val at = issuerSigned.indexOfBytes(value) + value.size
        assertEquals(0xf5.toByte(), issuerSigned[at])
        results = checkFiles(mapOf(Files.ISSUER_SIGNED to issuerSigned.flipBit(at)))
        assertFails(results, "issuer-signed-wallet-validation", "issuer-signed-case", "device-response-credential")
        results.assertReason("issuer-signed-wallet-validation", "Digest mismatch")
        results.assertReason("issuer-signed-case", "elementValue is not true")
    }

    @Test
    fun `changed bit in the MSO`() {
        val item = Cbor.encode(Cbor.decode(issuerSigned)["nameSpaces"]["eu.europa.ec.av.1"].asArray[0])
        val digest = sha256(item)
        var results = checkFiles(mapOf(flipIn(Files.ISSUER_SIGNED, digest)))
        assertFails(results, "issuer-signed-wallet-validation", "device-response-credential")
        results.assertReason("issuer-signed-wallet-validation", "Signature on MSO failed to verify")
        results.assertReason("issuer-signed-wallet-validation", "Digest mismatch")

        results = checkFiles(mapOf(flipIn(Files.DEVICE_RESPONSE, digest)))
        assertFails(results, "device-response-verification", "device-response-credential")
        results.assertReason("device-response-verification", "Signature on MSO failed to verify")
    }

    @Test
    fun `changed bit in the certificate file`() {
        val certificate = X509Cert(ByteString(file(Files.ISSUER_CERT)))
        val results = checkFiles(mapOf(flipIn(Files.ISSUER_CERT, certificate.signature)))
        assertFails(
            results,
            "certificate-self-signature",
            "issuer-signed-certificate",
            "device-response-certificate",
        )
        results.assertReason("certificate-self-signature", "ML-DSA signature verification failed")
    }

    /**
     * Multipaz's own verification never checks the certificate's self-signature, so a certificate
     * damaged consistently everywhere is caught only by the separate X509Cert.verify call.
     */
    @Test
    fun `changed bit in the certificate everywhere it appears`() {
        val old = file(Files.ISSUER_CERT)
        val certificate = X509Cert(ByteString(old))
        val new = old.flipBit(old.indexOfBytes(certificate.signature) + 100)
        val results = checkFiles(
            mapOf(
                Files.ISSUER_CERT to new,
                Files.ISSUER_SIGNED to issuerSigned.replaceOnce(old, new),
                Files.DEVICE_RESPONSE to response.replaceOnce(old, new),
            )
        )
        assertFails(results, "certificate-self-signature")
    }

    @Test
    fun `changed bit in the transcript`() {
        // The last byte is inside the handover hash.
        val transcript = file(Files.SESSION_TRANSCRIPT)
        val results = checkFiles(mapOf(Files.SESSION_TRANSCRIPT to transcript.flipBit(transcript.size - 1)))
        assertFails(results, "session-transcript", "device-response-verification")
        results.assertReason("device-response-verification", "Device authentication signature failed to verify")
        results.assertReason("session-transcript", "differs from what Multipaz computes")
    }

    @Test
    fun `wrong docType in case json`() {
        val case = Case.SAMPLE.copy(docType = "org.iso.18013.5.1.mDL")
        val results = checkFiles(mapOf(Files.CASE to ascii(case.toJson())))
        assertFails(results, "issuer-signed-wallet-validation", "issuer-signed-case", "device-response-verification")
        results.assertReason("issuer-signed-wallet-validation", "does not match MSO docType")
        results.assertReason("device-response-verification", "Cannot resolve DocRequest")
    }

    @Test
    fun `wrong docType outside the signed part of the response`() {
        val old = cborText("docType") + cborText("eu.europa.ec.av.1")
        val new = cborText("docType") + cborText("eu.europa.ec.av.2")
        // The first is Document.docType; the second sits inside the MSO.
        val start = response.indexOfBytes(old)
        val changed = response.copyOfRange(0, start) + new + response.copyOfRange(start + old.size, response.size)
        val results = checkFiles(mapOf(Files.DEVICE_RESPONSE to changed))
        assertFails(results, "device-response-verification")
        results.assertReason("device-response-verification", "Cannot resolve DocRequest")

        // Even when the request asks for that docType too, the MSO gives it away.
        val case = Case.SAMPLE.copy(docType = "eu.europa.ec.av.2")
        val asked = checkFiles(mapOf(Files.DEVICE_RESPONSE to changed, Files.CASE to ascii(case.toJson())))
        asked.assertReason("device-response-verification", "Mismatch between docType in document and MSO")
    }

    @Test
    fun `wrong element, namespace, request or dates in case json`() {
        fun with(case: Case) = checkFiles(mapOf(Files.CASE to ascii(case.toJson())))

        var results = with(Case.SAMPLE.copy(element = "age_over_21"))
        assertFails(results, "issuer-signed-case", "device-response-verification")
        results = with(Case.SAMPLE.copy(namespace = "eu.europa.ec.av.2"))
        assertFails(results, "issuer-signed-case", "device-response-verification")
        for (other in listOf(
            Case.SAMPLE.copy(clientId = "x509_san_dns:evil.example"),
            Case.SAMPLE.copy(nonce = "another"),
            Case.SAMPLE.copy(responseUri = "https://shop.example/other"),
        )) {
            assertFails(with(other), "session-transcript")
        }
        results = with(Case.SAMPLE.copy(validUntil = Instant.parse("2027-01-18T00:00:00Z")))
        assertFails(results, "issuer-signed-case")
    }

    @Test
    fun `validity period and its edges`() {
        fun at(time: Instant) = checkFiles(at = time)
        val from = Case.SAMPLE.validFrom
        val until = Case.SAMPLE.validUntil

        assertPasses(at(from))
        assertPasses(at(until - 1.seconds))

        // The contract excludes validUntil itself; Multipaz includes it.
        var results = at(until)
        assertFails(results, "issuer-signed-case")

        results = at(until + 1.seconds)
        assertFails(results, "issuer-signed-wallet-validation", "issuer-signed-case", "device-response-verification")
        results.assertReason("issuer-signed-wallet-validation", "MSO is expired")
        results.assertReason("device-response-verification", "MSO is not valid anymore")

        // Before validFrom, wallet validation only warns.
        results = at(from - 1.seconds)
        assertFails(results, "issuer-signed-case", "device-response-verification")
        results.assertReason("device-response-verification", "MSO is not yet valid")
        val warnings = results.single { it.name == "issuer-signed-wallet-validation" }.warnings
        assertTrue(warnings.any { it.contains("not yet valid") }, warnings.toString())
    }

    @Test
    fun `an expired credential is rejected at the current time`() {
        val old = Case.SAMPLE.copy(
            signed = Instant.parse("2024-12-23T00:00:00Z"),
            validFrom = Instant.parse("2024-12-23T00:00:00Z"),
            validUntil = Instant.parse("2025-01-13T00:00:00Z"),
            verifyAt = Instant.parse("2024-12-24T00:00:00Z"),
        )
        val files = runBlocking { produce(old) }.files
        assertPasses(checkFiles(base = files))
        // Without verifyAt, check uses the clock.
        val results = checkFiles(mapOf(Files.CASE to ascii(old.copy(verifyAt = null).toJson())), base = files)
        assertFails(results, "issuer-signed-wallet-validation", "issuer-signed-case", "device-response-verification")
        results.assertReason("device-response-verification", "MSO is not valid anymore")
    }

    @Test
    fun `wrong device key`() {
        val other = mlDsaKeyFromSeed(ByteArray(32) { 7 })
        var results = checkFiles(mapOf(Files.DEVICE_PUBLIC to other.publicKey.encoded.toByteArray()))
        assertFails(results, "issuer-signed-wallet-validation", "issuer-signed-case", "device-response-credential")
        results.assertReason("issuer-signed-wallet-validation", "does not match deviceKey in MSO")

        // A response signed by a key that is not the one in the MSO.
        val signature = runBlocking { Crypto.sign(other, Algorithm.ML_DSA_65, deviceToBeSigned()).signature }
        results = checkFiles(
            mapOf(Files.DEVICE_RESPONSE to response.replaceOnce(deviceSignature().signature, signature))
        )
        assertFails(results, "device-response-verification")
        results.assertReason("device-response-verification", "Device authentication signature failed to verify")
    }

    @Test
    fun `each missing file fails the checks that need it`() {
        for (name in Files.ALL) {
            val results = checkFiles(mapOf(name to null), base = produced.files - name)
            assertTrue(results.failed().isNotEmpty(), name)
            assertTrue(results.none { !it.passed && it.message.isEmpty() }, name)
            val message = results.first { !it.passed }.message
            assertTrue(message.contains(name), "$name: $message")
        }
    }

    @Test
    fun `malformed case json fails with its reason`() {
        for ((text, reason) in listOf(
            "" to "JsonDecodingException",
            "[]" to "IllegalArgumentException",
            "{}" to "case.json is missing 'docType'",
            """{"docType":1}""" to "'docType' is not a string",
            Case.SAMPLE.toJson().replace("2027-01-11T00:00:00Z", "next week") to "next week",
        )) {
            val results = checkFiles(mapOf(Files.CASE to ascii(text)))
            assertArrayEquals(arrayOf("case-file"), results.map { it.name }.toTypedArray())
            assertTrue(!results[0].passed && results[0].message.contains(reason), results[0].message)
        }
    }
}
