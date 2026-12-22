package bareproof.interop

import java.io.File
import java.security.MessageDigest
import kotlin.time.Instant
import kotlinx.io.bytestring.ByteString
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseLabel
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.AsymmetricKey
import org.multipaz.crypto.MlDsaPrivateKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PrivateKey
import org.multipaz.crypto.X500Name
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509KeyUsage
import org.multipaz.document.buildDocumentStore
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.issuersigned.IssuerNamespaces
import org.multipaz.mdoc.issuersigned.IssuerSignedItem
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.buildDeviceResponse
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage

/** Throwaway test values: anyone can derive these from the source. Never use them for anything real. */
private fun fixedBytes(label: String): ByteArray =
    MessageDigest.getInstance("SHA-256").digest("bareproof-interop throwaway $label".encodeToByteArray())

fun mlDsaKeyFromSeed(seed: ByteArray): MlDsaPrivateKey {
    val publicKey = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
        .publicKeyParameters.encoded
    return MlDsaPrivateKey(
        Algorithm.ML_DSA_65,
        ByteString(seed),
        MlDsaPublicKey(Algorithm.ML_DSA_65, ByteString(publicKey)),
    )
}

suspend fun issuerCertificate(
    key: PrivateKey,
    algorithm: Algorithm,
    notBefore: Instant,
    notAfter: Instant,
): X509Cert {
    val name = X500Name.fromName("CN=Bareproof interop throwaway issuer")
    return X509Cert.Builder(
        publicKey = key.publicKey,
        signingKey = AsymmetricKey.AnonymousExplicit(key, algorithm),
        serialNumber = ASN1Integer(1L),
        subject = name,
        issuer = name,
        validFrom = notBefore,
        validUntil = notAfter,
    )
        .setKeyUsage(setOf(X509KeyUsage.DIGITAL_SIGNATURE))
        .setBasicConstraints(false, null)
        .build()
}

/** Everything `produce` writes, plus the throwaway keys so that tests can build attacks from it. */
class Produced(
    val files: Map<String, ByteArray>,
    val issuerKey: PrivateKey,
    val deviceKey: MlDsaPrivateKey,
    val certificate: X509Cert,
)

/**
 * [issuerKey] and [issuerAlgorithm] exist only so that tests can build an otherwise identical
 * credential with a classical issuer. `produce` on the command line always uses ML-DSA-65.
 */
suspend fun produce(
    case: Case = Case.SAMPLE,
    issuerKey: PrivateKey = mlDsaKeyFromSeed(fixedBytes("issuer key")),
    issuerAlgorithm: Algorithm = Algorithm.ML_DSA_65,
): Produced {
    val deviceKey = mlDsaKeyFromSeed(fixedBytes("device key"))
    val certificate = issuerCertificate(issuerKey, issuerAlgorithm, case.signed, Instant.parse("2027-12-31T00:00:00Z"))
    val signer = AsymmetricKey.X509CertifiedExplicit(X509CertChain(listOf(certificate)), issuerKey, issuerAlgorithm)

    // A wallet: a document store holding one key-bound credential.
    val storage = EphemeralStorage()
    val secureArea = SoftwareSecureArea.create(storage)
    val repository = SecureAreaRepository.Builder().add(secureArea).build()
    val store = buildDocumentStore(storage = storage, secureAreaRepository = repository) {}
    val document = store.createDocument(displayName = "Over 18")
    val credential = KeyBoundMdocCredential.create(
        document = document,
        asReplacementForIdentifier = null,
        domain = "mdoc",
        secureArea = secureArea,
        docType = case.docType,
        createKeySettings = SoftwareCreateKeySettings.Builder()
            .setAlgorithm(Algorithm.ML_DSA_65)
            .setPrivateKey(deviceKey)
            .build(),
    )

    val item = IssuerSignedItem.fromValues(
        digestId = 0,
        random = ByteString(fixedBytes("item random")),
        dataElementIdentifier = case.element,
        dataElementValue = true.toDataItem(),
    )
    val namespaces = IssuerNamespaces(mapOf(case.namespace to mapOf(case.element to item)))
    val mso = MobileSecurityObject(
        version = "1.0",
        docType = case.docType,
        signedAt = case.signed,
        validFrom = case.validFrom,
        validUntil = case.validUntil,
        expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256,
        valueDigests = namespaces.getValueDigests(Algorithm.SHA256),
        deviceKey = credential.getAttestation().publicKey,
    )
    val issuerAuth = Cose.coseSign1Sign(
        signingKey = signer,
        message = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(mso.toDataItem())))),
        includeMessageInPayload = true,
        protectedHeaders = mapOf<CoseLabel, DataItem>(
            CoseNumberLabel(Cose.COSE_LABEL_ALG) to issuerAlgorithm.coseAlgorithmIdentifier!!.toDataItem()
        ),
        unprotectedHeaders = mapOf<CoseLabel, DataItem>(
            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to signer.certChain.toDataItem()
        ),
    )
    val issuerSigned = Cbor.encode(
        buildCborMap {
            put("nameSpaces", namespaces.toDataItem())
            put("issuerAuth", issuerAuth.toDataItem())
        }
    )

    val validation = credential.validate(ByteString(issuerSigned), case.verifyAt ?: case.validFrom)
    check(!validation.hasErrors && validation.warnings.isEmpty()) {
        "Multipaz rejects its own credential: ${(validation.errors + validation.warnings).joinToString { it.message }}"
    }
    credential.certify(ByteString(issuerSigned))

    // Present it the way Multipaz's OpenID4VP code does: from the stored credential.
    val transcript = multipazSessionTranscript(case)
    val response = buildDeviceResponse(sessionTranscript = transcript, status = DeviceResponse.STATUS_OK) {
        addDocument(
            credential = credential,
            requestedClaims = listOf(
                MdocRequestedClaim(
                    docType = case.docType,
                    namespaceName = case.namespace,
                    dataElementName = case.element,
                    intentToRetain = false,
                )
            ),
        )
    }

    return Produced(
        files = mapOf(
            Files.ISSUER_SIGNED to issuerSigned,
            Files.DEVICE_RESPONSE to Cbor.encode(response.toDataItem()),
            Files.ISSUER_CERT to certificate.encoded.toByteArray(),
            Files.DEVICE_PUBLIC to deviceKey.publicKey.encoded.toByteArray(),
            Files.SESSION_TRANSCRIPT to Cbor.encode(transcript),
            Files.CASE to case.toJson().encodeToByteArray(),
        ),
        issuerKey = issuerKey,
        deviceKey = deviceKey,
        certificate = certificate,
    )
}

fun write(produced: Produced, dir: File) {
    dir.mkdirs()
    for ((name, bytes) in produced.files) File(dir, name).writeBytes(bytes)
}
