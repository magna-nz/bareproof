package bareproof.interop

import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.file.Files as Paths
import java.nio.file.StandardCopyOption
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.Algorithm
import org.multipaz.document.DocumentStore
import org.multipaz.document.buildDocumentStore
import org.multipaz.securearea.BatchCreateKeyResult
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyInfo
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.ephemeral.EphemeralStorage

/**
 * Multipaz's software key store, refusing to make any key that is not ML-DSA-65.
 *
 * Multipaz 0.103.0 falls back to P-256 without a word when a server's metadata lists no algorithms
 * (JsonParsing.kt, preferredAlgorithm), whatever the client preferences say.
 */
class MlDsaOnlySecureArea(private val inner: SecureArea) : SecureArea by inner {
    override suspend fun createKey(alias: String?, createKeySettings: CreateKeySettings): KeyInfo {
        require(createKeySettings)
        return inner.createKey(alias, createKeySettings)
    }

    override suspend fun batchCreateKey(numKeys: Int, createKeySettings: CreateKeySettings): BatchCreateKeyResult {
        require(createKeySettings)
        return inner.batchCreateKey(numKeys, createKeySettings)
    }

    private fun require(settings: CreateKeySettings) {
        check(settings.algorithm == Algorithm.ML_DSA_65) {
            "Refusing to make a ${settings.algorithm.name} key: only ML-DSA-65 is allowed"
        }
    }
}

class Wallet(
    val store: DocumentStore,
    val secureArea: SecureArea,
    val repository: SecureAreaRepository,
    /** Writes the wallet to disk now. An app whose storage saves each change itself does not need this. */
    val save: suspend () -> Unit,
)

private const val WALLET_FILE = "wallet.cbor"

/** One lock per wallet in this process; the file lock below covers other processes. */
private val locks = ConcurrentHashMap<String, Mutex>()

/**
 * Loads the wallet in [dir], runs [block] on it and writes it back, also when [block] fails, so that
 * what Multipaz used up or deleted stays used up or deleted.
 *
 * The file holds private keys in the clear. It is for throwaway test wallets only.
 */
suspend fun <T> withWallet(dir: File, create: Boolean, block: suspend (Wallet) -> T): T {
    val file = File(dir, WALLET_FILE)
    if (create) dir.mkdirs() else require(file.isFile) { "No wallet in ${dir.path}" }
    return locks.getOrPut(dir.canonicalPath) { Mutex() }.withLock {
        RandomAccessFile(File(dir, "lock"), "rw").channel.use { channel ->
            channel.lock().use {
                val storage = if (file.isFile) {
                    EphemeralStorage.deserialize(ByteString(file.readBytes()))
                } else {
                    EphemeralStorage()
                }
                val secureArea = MlDsaOnlySecureArea(SoftwareSecureArea.create(storage))
                val repository = SecureAreaRepository.Builder().add(secureArea).build()
                val store = buildDocumentStore(storage, repository) {}
                val save = suspend {
                    val temporary = File(dir, "$WALLET_FILE.new")
                    val bytes = storage.serialize().toByteArray()
                    FileOutputStream(temporary).use {
                        it.write(bytes)
                        it.fd.sync() // So that a power cut cannot bring the old file back.
                    }
                    Paths.move(temporary.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
                    Unit
                }
                try {
                    block(Wallet(store, secureArea, repository, save))
                } finally {
                    save()
                }
            }
        }
    }
}
