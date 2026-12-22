package bareproof.interop

import kotlinx.coroutines.runBlocking
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.asn1.ASN1Integer
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.X509Cert
import kotlinx.io.bytestring.ByteString

class MlDsaTest {
    /** BouncyCastle directly, pure ML-DSA-65 with the default empty context. */
    private fun verifies(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        val signer = MLDSASigner()
        signer.init(false, MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey))
        signer.update(message, 0, message.size)
        return signer.verifySignature(signature)
    }

    private fun certificate() = X509Cert(ByteString(file(Files.ISSUER_CERT)))
    private fun issuerPublicKey() = (certificate().publicKey as MlDsaPublicKey).encoded.toByteArray()
    private val issuerKey get() = produced.issuerKey as MlDsaPrivateKey

    private fun sign(key: MlDsaPrivateKey, message: ByteArray, context: String): ByteArray = runBlocking {
        Crypto.sign(key, Algorithm.ML_DSA_65, message, ascii(context)).signature
    }

    @Test
    fun `both COSE signatures declare -49 and are 3309 bytes`() {
        for (sign1 in listOf(issuerAuth(), deviceSignature())) {
            assertEquals(-49, sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]!!.asNumber.toInt())
            assertEquals(1, sign1.protectedHeaders.size)
            assertEquals(3309, sign1.signature.size)
        }
        assertEquals(setOf(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN)), issuerAuth().unprotectedHeaders.keys)
        assertTrue(deviceSignature().unprotectedHeaders.isEmpty())
    }

    @Test
    fun `both signatures verify under BouncyCastle with an empty context over the contract's bytes`() {
        assertTrue(verifies(issuerPublicKey(), issuerToBeSigned(), issuerAuth().signature))
        assertTrue(verifies(file(Files.DEVICE_PUBLIC), deviceToBeSigned(), deviceSignature().signature))
        assertFalse(verifies(issuerPublicKey(), issuerToBeSigned().flipBit(20), issuerAuth().signature))
    }

    @Test
    fun `the certificate is ML-DSA-65 with exactly the two extensions section 4 names`() {
        val certificate = certificate()
        assertEquals("2.16.840.1.101.3.4.3.18", certificate.signatureAlgorithmOid)
        assertEquals(3309, certificate.signature.size)
        assertEquals(1952, issuerPublicKey().size)
        assertEquals(setOf("2.5.29.15", "2.5.29.19"), certificate.criticalExtensionOIDs)
        assertEquals(emptySet<String>(), certificate.nonCriticalExtensionOIDs)
        // AlgorithmIdentifier with no parameters: SEQUENCE { OID } only.
        val identifier = byteArrayOf(0x30, 0x0b, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12)
        val der = file(Files.ISSUER_CERT)
        var found = 0
        var from = 0
        while (der.indexOfBytes(identifier, from).also { from = it + 1 } >= 0) found++
        assertEquals(3, found)
        assertTrue(verifies(issuerPublicKey(), certificate.tbsCertificate, certificate.signature))
    }

    @Test
    fun `an issuer signature made with a non-empty context is rejected`() {
        val withEmpty = sign(issuerKey, issuerToBeSigned(), "")
        val withContext = sign(issuerKey, issuerToBeSigned(), "bareproof")
        // Control: a fresh empty-context signature spliced into the same place is accepted.
        fun splice(signature: ByteArray) = mapOf(
            Files.ISSUER_SIGNED to file(Files.ISSUER_SIGNED).replaceOnce(issuerAuth().signature, signature),
            Files.DEVICE_RESPONSE to file(Files.DEVICE_RESPONSE).replaceOnce(issuerAuth().signature, signature),
        )
        assertPasses(checkFiles(splice(withEmpty)))
        val results = checkFiles(splice(withContext))
        assertFails(results, "issuer-signed-wallet-validation", "device-response-verification")
        results.assertReason("issuer-signed-wallet-validation", "Signature on MSO failed to verify")
        results.assertReason("device-response-verification", "Signature on MSO failed to verify")
    }

    @Test
    fun `a device signature made with a non-empty context is rejected`() {
        val original = deviceSignature().signature
        fun splice(signature: ByteArray) =
            mapOf(Files.DEVICE_RESPONSE to file(Files.DEVICE_RESPONSE).replaceOnce(original, signature))
        assertPasses(checkFiles(splice(sign(produced.deviceKey, deviceToBeSigned(), ""))))
        val results = checkFiles(splice(sign(produced.deviceKey, deviceToBeSigned(), "bareproof")))
        assertFails(results, "device-response-verification")
        results.assertReason("device-response-verification", "Device authentication signature failed to verify")
    }

    @Test
    fun `a certificate signed with a non-empty context is rejected`() {
        val certificate = certificate()
        val forged = file(Files.ISSUER_CERT)
            .replaceOnce(certificate.signature, sign(issuerKey, certificate.tbsCertificate, "bareproof"))
        val results = checkFiles(replaceCertificate(forged))
        assertFails(results, "certificate-self-signature")
        results.assertReason("certificate-self-signature", "ML-DSA signature verification failed")
    }

    /** Puts [der] in issuer-cert.der and in both x5chain headers. */
    private fun replaceCertificate(der: ByteArray): Map<String, ByteArray> {
        val old = file(Files.ISSUER_CERT)
        assertEquals(old.size, der.size)
        return mapOf(
            Files.ISSUER_CERT to der,
            Files.ISSUER_SIGNED to file(Files.ISSUER_SIGNED).replaceOnce(old, der),
            Files.DEVICE_RESPONSE to file(Files.DEVICE_RESPONSE).replaceOnce(old, der),
        )
    }

    @Test
    fun `a P-256 signature in place of an ML-DSA one is rejected`() {
        val key = runBlocking { Crypto.createEcPrivateKey(EcCurve.P256) }
        fun p256(message: ByteArray) = runBlocking {
            Crypto.sign(key, Algorithm.ES256, message).toCoseEncoded()
        }
        fun swap(files: String, old: ByteArray, new: ByteArray) =
            files to file(files).replaceOnce(cborBytes(old), cborBytes(new))

        val issuer = p256(issuerToBeSigned())
        assertEquals(64, issuer.size)
        var results = checkFiles(
            mapOf(
                swap(Files.ISSUER_SIGNED, issuerAuth().signature, issuer),
                swap(Files.DEVICE_RESPONSE, issuerAuth().signature, issuer),
            )
        )
        assertFails(
            results,
            "issuer-signed-wallet-validation",
            "issuer-signed-cose",
            "device-response-verification",
            "device-response-cose",
        )
        results.assertReason("issuer-signed-cose", "signature is 64 bytes")
        results.assertReason("issuer-signed-wallet-validation", "Signature on MSO failed to verify")

        results = checkFiles(mapOf(swap(Files.DEVICE_RESPONSE, deviceSignature().signature, p256(deviceToBeSigned()))))
        assertFails(results, "device-response-verification", "device-response-cose")
        results.assertReason("device-response-cose", "deviceSignature signature is 64 bytes")
        results.assertReason("device-response-verification", "Device authentication signature failed to verify")
    }

    /**
     * Multipaz takes the algorithm from the header and certificate, so a wholly P-256 issuer is
     * fine by it. Only the harness's own checks insist on ML-DSA.
     */
    @Test
    fun `a consistent P-256 issuer is accepted by multipaz and rejected by the harness`() {
        val classical = runBlocking {
            produce(
                issuerKey = Crypto.createEcPrivateKey(EcCurve.P256),
                issuerAlgorithm = Algorithm.ES256,
            )
        }
        val results = checkFiles(base = classical.files)
        assertFails(results, "certificate-algorithm", "issuer-signed-cose", "device-response-cose")
        results.assertReason("issuer-signed-cose", "issuerAuth COSE alg is -7")
        results.assertReason("device-response-cose", "issuerAuth COSE alg is -7")
    }

    /** The key and the signature on the certificate are checked separately. */
    @Test
    fun `a certificate that mixes ML-DSA and P-256 is rejected`() {
        val mlDsa = produced.issuerKey as MlDsaPrivateKey
        val ec = runBlocking { Crypto.createEcPrivateKey(EcCurve.P256) }
        fun certificateFor(subject: PublicKey, signer: PrivateKey, algorithm: Algorithm) = runBlocking {
            val name = X500Name.fromName("CN=mixed")
            X509Cert.Builder(
                publicKey = subject,
                signingKey = AsymmetricKey.AnonymousExplicit(signer, algorithm),
                serialNumber = ASN1Integer(2L),
                subject = name,
                issuer = name,
                validFrom = Case.SAMPLE.signed,
                validUntil = Case.SAMPLE.validUntil,
            ).build().encoded.toByteArray()
        }
        for (der in listOf(
            certificateFor(mlDsa.publicKey, ec, Algorithm.ESP256),
            certificateFor(ec.publicKey, mlDsa, Algorithm.ML_DSA_65),
        )) {
            val results = checkFiles(mapOf(Files.ISSUER_CERT to der))
            assertTrue("certificate-algorithm" in results.failed(), results.joinToString("\n") { it.toJsonLine() })
        }
    }

    @Test
    fun `an untrusted but otherwise valid issuer is rejected by the certificate check`() {
        val other = runBlocking { produce(issuerKey = Crypto.createMlDsaPrivateKey(Algorithm.ML_DSA_65)) }
        val results = checkFiles(mapOf(Files.ISSUER_CERT to other.files.getValue(Files.ISSUER_CERT)))
        assertFails(results, "issuer-signed-certificate", "device-response-certificate")
        results.assertReason("issuer-signed-certificate", "not the trusted issuer-cert.der")
    }
}
