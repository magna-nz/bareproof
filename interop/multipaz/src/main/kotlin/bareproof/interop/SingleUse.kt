package bareproof.interop

import io.ktor.client.HttpClient
import io.ktor.client.engine.HttpClientEngine
import io.ktor.client.engine.HttpClientEngineConfig
import io.ktor.client.engine.HttpClientEngineFactory
import io.ktor.client.request.HttpRequestData
import io.ktor.client.request.HttpResponseData
import io.ktor.http.HttpMethod
import io.ktor.utils.io.InternalAPI
import org.multipaz.document.Document
import org.multipaz.document.DocumentStore
import org.multipaz.provisioning.DocumentProvisioningHandler
import org.multipaz.provisioning.DocumentProvisioningSettings
import org.multipaz.securearea.SecureArea

/**
 * Deletes every credential that has been used, with its key.
 *
 * Multipaz 0.103.0 only counts each use, and presents a used credential again when it has no other.
 * If your app also holds documents that may be shown more than once, leave those out here.
 */
suspend fun deleteUsed(store: DocumentStore) {
    for (document in store.listDocuments()) {
        for (credential in document.getCertifiedCredentials()) {
            if (credential.usageCount > 0) document.deleteCredential(credential.identifier)
        }
    }
}

/**
 * Runs [beforePost] before each POST. If it fails, nothing is sent.
 *
 * Multipaz counts the use of a credential, saves that, and then posts the answer through the app's HTTP
 * engine. That makes this the last moment to delete the credential before the answer leaves.
 */
class BeforePost<T : HttpClientEngineConfig>(
    private val inner: HttpClientEngineFactory<T>,
    private val beforePost: suspend () -> Unit,
) : HttpClientEngineFactory<T> {
    override fun create(block: T.() -> Unit): HttpClientEngine = Before(inner.create(block), beforePost)

    @OptIn(InternalAPI::class) // Ktor marks the two functions that every engine has as internal.
    private class Before(private val engine: HttpClientEngine, private val beforePost: suspend () -> Unit) : HttpClientEngine by engine {
        override suspend fun execute(data: HttpRequestData): HttpResponseData {
            if (data.method == HttpMethod.Post) beforePost()
            return engine.execute(data)
        }

        // Not the wrapped engine's own, which would call its execute and not the one above.
        override fun install(client: HttpClient) = super<HttpClientEngine>.install(client)
    }
}

/**
 * Refills a batch that has become smaller, not only one that holds used credentials.
 *
 * Multipaz 0.103.0 looks for used or expiring credentials to replace. Once they are deleted it finds none,
 * and does not ask the issuer again until the whole batch has gone. If the issuer allows fewer at a time than
 * the settings ask for, this asks on every refill, and gets nothing when the batch is full.
 */
class TopUpHandler(
    secureArea: SecureArea,
    documentStore: DocumentStore,
    private val settings: DocumentProvisioningSettings,
) : DocumentProvisioningHandler(
    secureArea = secureArea,
    documentStore = documentStore,
    defaultDocumentProvisioningSettings = settings,
) {
    override suspend fun haveCredentialsToRefresh(document: Document): Boolean =
        super.haveCredentialsToRefresh(document) ||
            document.getCertifiedCredentials().size < settings.keyBoundCredentialNumPerDomain
}
