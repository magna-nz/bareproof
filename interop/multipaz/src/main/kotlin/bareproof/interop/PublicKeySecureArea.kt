package bareproof.interop

import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.SecretKey
import org.multipaz.crypto.SecureByteString
import org.multipaz.crypto.Signature
import org.multipaz.prompt.Reason
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.KeyInfo
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.SecureArea

/**
 * Stands in for the wallet's key storage when only the device *public* key is known.
 * `KeyBoundMdocCredential.validate` asks for nothing but [getKeyInfo], to compare the
 * stored key with the one in the MSO.
 */
class PublicKeySecureArea(private val publicKey: PublicKey) : SecureArea {
    private class Info(alias: String, key: PublicKey) :
        KeyInfo(alias, Algorithm.ML_DSA_65, key, KeyAttestation(key, null))

    override val identifier = "BareproofPublicKeyOnly"
    override val displayName = "Public key only"
    override val supportedAlgorithms = listOf(Algorithm.ML_DSA_65)

    override suspend fun getKeyInfo(alias: String): KeyInfo = Info(alias, publicKey)
    override suspend fun getKeyInvalidated(alias: String) = false
    override suspend fun deleteKey(alias: String) = Unit

    override suspend fun createKey(alias: String?, createKeySettings: CreateKeySettings): KeyInfo =
        throw UnsupportedOperationException()

    override suspend fun sign(alias: String, dataToSign: ByteArray, unlockReason: Reason): Signature =
        throw UnsupportedOperationException()

    override suspend fun keyAgreement(alias: String, otherKey: EcPublicKey, unlockReason: Reason): SecureByteString =
        throw UnsupportedOperationException()

    override suspend fun unlockKey(alias: String, unlockReason: Reason): List<KeyUnlockData> =
        throw UnsupportedOperationException()
}
