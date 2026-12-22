package bareproof.interop

import java.io.File
import kotlin.time.Clock
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.cose.toCoseLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.document.buildDocumentStore
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.request.buildDeviceRequest
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.verification.VerificationUtil

const val ML_DSA_65_PUBLIC_KEY_SIZE = 1952
const val ML_DSA_65_SIGNATURE_SIZE = 3309
const val COSE_ML_DSA_65 = -49

data class CheckResult(
    val name: String,
    /** "multipaz" if Multipaz's own code decided, "harness" if this program's comparison did. */
    val source: String,
    val passed: Boolean,
    val message: String,
    val warnings: List<String>,
    val at: Instant,
) {
    fun toJsonLine(): String = buildJsonObject {
        put("name", name)
        put("result", if (passed) "pass" else "fail")
        put("source", source)
        put("message", message)
        putJsonArray("warnings") { warnings.forEach { add(it) } }
        put("at", at.toString())
    }.toString()
}

private class Outcome(val message: String, val warnings: List<String> = emptyList())

private class Rejected(message: String, val warnings: List<String> = emptyList()) : Exception(message)

private fun expect(condition: Boolean, message: () -> String) {
    if (!condition) throw Rejected(message())
}

/** Every exception message down the cause chain: Multipaz often puts the reason in the cause. */
private fun describe(e: Throwable): String = generateSequence(e) { it.cause }
    .take(5)
    .joinToString(": ") { "${it::class.simpleName}: ${it.message}" }

private fun issuerAuthOf(issuerSigned: DataItem): CoseSign1 = issuerSigned["issuerAuth"].asCoseSign1

private fun msoOf(issuerAuth: CoseSign1): MobileSecurityObject =
    MobileSecurityObject.fromDataItem(Cbor.decode(Cbor.decode(issuerAuth.payload!!).asTagged.asBstr))

private fun algorithmOf(sign1: CoseSign1): Int? =
    sign1.protectedHeaders[CoseNumberLabel(Cose.COSE_LABEL_ALG)]?.asNumber?.toInt()

private fun certificateOf(issuerAuth: CoseSign1): ByteArray {
    val chain = issuerAuth.unprotectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
        ?: issuerAuth.protectedHeaders[Cose.COSE_LABEL_X5CHAIN.toCoseLabel]
        ?: throw Rejected("no x5chain")
    val certificates = chain.asX509CertChain.certificates
    expect(certificates.size == 1) { "x5chain holds ${certificates.size} certificates, expected 1" }
    return certificates[0].encoded.toByteArray()
}

private fun mlDsaSignature(label: String, sign1: CoseSign1) {
    val alg = algorithmOf(sign1)
    expect(alg == COSE_ML_DSA_65) { "$label COSE alg is $alg, expected $COSE_ML_DSA_65 (ML-DSA-65)" }
    expect(sign1.signature.size == ML_DSA_65_SIGNATURE_SIZE) {
        "$label signature is ${sign1.signature.size} bytes, expected $ML_DSA_65_SIGNATURE_SIZE"
    }
}

/** Runs every check on the files in [dir]. A check that cannot run fails; none is skipped. */
suspend fun check(dir: File, atOverride: Instant? = null): List<CheckResult> {
    val case = try {
        Case.read(dir)
    } catch (e: Exception) {
        return listOf(CheckResult("case-file", "harness", false, describe(e), emptyList(), atOverride ?: Clock.System.now()))
    }
    val at = atOverride ?: case.verifyAt ?: Clock.System.now()
    val results = mutableListOf<CheckResult>()

    suspend fun run(name: String, source: String, block: suspend () -> Outcome) {
        val result = try {
            val outcome = block()
            CheckResult(name, source, true, outcome.message, outcome.warnings, at)
        } catch (e: Rejected) {
            CheckResult(name, source, false, e.message!!, e.warnings, at)
        } catch (e: Throwable) {
            CheckResult(name, source, false, describe(e), emptyList(), at)
        }
        results.add(result)
    }

    fun bytes(name: String): ByteArray = File(dir, name).readBytes()
    fun issuerSigned(): DataItem = Cbor.decode(bytes(Files.ISSUER_SIGNED))
    fun devicePublicKey(): MlDsaPublicKey =
        MlDsaPublicKey(Algorithm.ML_DSA_65, ByteString(bytes(Files.DEVICE_PUBLIC)))
    fun document(): DataItem {
        val documents = Cbor.decode(bytes(Files.DEVICE_RESPONSE))["documents"].asArray
        expect(documents.size == 1) { "device response holds ${documents.size} documents, expected 1" }
        return documents[0]
    }

    run("certificate-self-signature", "multipaz") {
        val certificate = X509Cert(ByteString(bytes(Files.ISSUER_CERT)))
        certificate.verify(certificate.publicKey)
        Outcome("X509Cert.verify accepts the certificate under its own key")
    }

    run("certificate-algorithm", "harness") {
        val certificate = X509Cert(ByteString(bytes(Files.ISSUER_CERT)))
        expect(certificate.signatureAlgorithm == Algorithm.ML_DSA_65) {
            "certificate is signed with ${certificate.signatureAlgorithm}, expected ML_DSA_65"
        }
        val key = certificate.publicKey as? MlDsaPublicKey
        expect(key?.algorithm == Algorithm.ML_DSA_65 && key.encoded.size == ML_DSA_65_PUBLIC_KEY_SIZE) {
            "certificate key is not ML-DSA-65"
        }
        Outcome("certificate key and signature are ML-DSA-65")
    }

    run("issuer-signed-wallet-validation", "multipaz") {
        val storage = EphemeralStorage()
        val secureArea = PublicKeySecureArea(devicePublicKey())
        val repository = SecureAreaRepository.Builder().add(secureArea).build()
        val store = buildDocumentStore(storage = storage, secureAreaRepository = repository) {}
        val credential = KeyBoundMdocCredential.createForExistingAlias(
            document = store.createDocument(displayName = "check"),
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = case.docType,
            existingKeyAlias = "device",
        )
        val validation = credential.validate(ByteString(bytes(Files.ISSUER_SIGNED)), at)
        val warnings = validation.warnings.map { it.message }
        if (validation.hasErrors) {
            throw Rejected(validation.errors.joinToString("; ") { it.message }, warnings)
        }
        Outcome("KeyBoundMdocCredential.validate reports no errors", warnings)
    }

    run("issuer-signed-cose", "harness") {
        mlDsaSignature("issuerAuth", issuerAuthOf(issuerSigned()))
        Outcome("issuerAuth is COSE $COSE_ML_DSA_65 with a $ML_DSA_65_SIGNATURE_SIZE-byte signature")
    }

    run("issuer-signed-certificate", "harness") {
        expect(certificateOf(issuerAuthOf(issuerSigned())).contentEquals(bytes(Files.ISSUER_CERT))) {
            "certificate in issuerAuth is not the trusted issuer-cert.der"
        }
        Outcome("issuerAuth carries exactly issuer-cert.der")
    }

    run("issuer-signed-case", "harness") {
        val signed = issuerSigned()
        val mso = msoOf(issuerAuthOf(signed))
        expect(mso.docType == case.docType) { "MSO docType is '${mso.docType}', case says '${case.docType}'" }
        expect(mso.signedAt == case.signed && mso.validFrom == case.validFrom && mso.validUntil == case.validUntil) {
            "MSO dates ${mso.signedAt} / ${mso.validFrom} / ${mso.validUntil} differ from case.json"
        }
        expect(mso.deviceKey == devicePublicKey()) { "MSO deviceKey is not device-public.bin" }
        // Contract section 7: from validFrom up to, but not including, validUntil. Multipaz itself
        // accepts the instant validUntil, and only warns about a validFrom still in the future here.
        expect(at >= mso.validFrom && at < mso.validUntil) { "not valid at $at" }
        val namespaces = signed["nameSpaces"].asMap
        expect(namespaces.size == 1) { "expected one namespace, found ${namespaces.size}" }
        val (namespace, items) = namespaces.entries.single()
        expect(namespace.asTstr == case.namespace) { "namespace is '${namespace.asTstr}'" }
        expect(items.asArray.size == 1) { "expected one item, found ${items.asArray.size}" }
        val item = items.asArray[0].asTaggedEncodedCbor
        expect(item["elementIdentifier"].asTstr == case.element) { "element is '${item["elementIdentifier"].asTstr}'" }
        expect(item["elementValue"] == Simple.TRUE) { "elementValue is not true" }
        Outcome("docType, dates, device key and the single true claim match case.json")
    }

    run("session-transcript", "multipaz") {
        val expected = Cbor.encode(multipazSessionTranscript(case))
        expect(expected.contentEquals(bytes(Files.SESSION_TRANSCRIPT))) {
            "session-transcript.cbor differs from what Multipaz computes for case.json: expected ${expected.toHex()}"
        }
        Outcome("identical to AuthorizationRequest.computeSessionTranscript")
    }

    run("device-response-verification", "multipaz") {
        val transcript = Cbor.decode(bytes(Files.SESSION_TRANSCRIPT))
        // With a request, Multipaz also checks that the docType and element asked for were returned.
        val request = buildDeviceRequest(sessionTranscript = transcript) {
            addDocRequest(
                docType = case.docType,
                nameSpaces = mapOf(case.namespace to mapOf(case.element to false)),
                docRequestInfo = null,
            )
        }
        val presentations = VerificationUtil.verifyMdocDeviceResponse(
            now = at,
            deviceResponse = Cbor.decode(bytes(Files.DEVICE_RESPONSE)),
            sessionTranscript = transcript,
            eReaderKey = null,
            documentTypeRepository = null,
            zkSystemRepository = null,
            request = request,
        )
        expect(presentations.size == 1) { "expected one presentation, found ${presentations.size}" }
        Outcome("VerificationUtil.verifyMdocDeviceResponse accepts one presentation")
    }

    run("device-response-cose", "harness") {
        val document = document()
        mlDsaSignature("issuerAuth", issuerAuthOf(document["issuerSigned"]))
        val deviceSignatureItem = document["deviceSigned"]["deviceAuth"]["deviceSignature"]
        // Multipaz reads anything that is not a byte string here as null.
        expect(deviceSignatureItem.asArray[2] == Simple.NULL) { "deviceSignature payload is not null" }
        val deviceSignature = deviceSignatureItem.asCoseSign1
        mlDsaSignature("deviceSignature", deviceSignature)
        Outcome("both signatures are COSE $COSE_ML_DSA_65 and $ML_DSA_65_SIGNATURE_SIZE bytes")
    }

    run("device-response-certificate", "harness") {
        val certificate = certificateOf(issuerAuthOf(document()["issuerSigned"]))
        expect(certificate.contentEquals(bytes(Files.ISSUER_CERT))) {
            "certificate in the device response is not the trusted issuer-cert.der"
        }
        Outcome("device response carries exactly issuer-cert.der")
    }

    run("device-response-credential", "harness") {
        // Multipaz accepts other version strings, such as "0.0".
        val version = Cbor.decode(bytes(Files.DEVICE_RESPONSE))["version"].asTstr
        expect(version == "1.0") { "DeviceResponse version is '$version', expected '1.0'" }
        val presented = document()["issuerSigned"]
        val issued = issuerSigned()
        expect(presented["issuerAuth"] == issued["issuerAuth"]) { "presented issuerAuth differs from issuer-signed.cbor" }
        expect(presented["nameSpaces"] == issued["nameSpaces"]) { "presented items differ from issuer-signed.cbor" }
        expect(msoOf(issuerAuthOf(presented)).deviceKey == devicePublicKey()) { "MSO deviceKey is not device-public.bin" }
        Outcome("the response presents the credential in issuer-signed.cbor")
    }

    return results
}

private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
