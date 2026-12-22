package bareproof.interop

import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.uriSchemePresentment
import org.multipaz.prompt.JvmPromptModel
import org.multipaz.prompt.promptModelSilentConsent

/** Answers an `openid4vp://` request link with Multipaz's `uriSchemePresentment` and silent consent. */
suspend fun present(link: String, walletDir: File, net: Net): JsonObject = Engine(net).use { engine ->
    withWallet(walletDir, create = false) { wallet ->
        val source = SimplePresentmentSource(
            documentStore = wallet.store,
            documentTypeRepository = DocumentTypeRepository(),
            showConsentPromptFn = ::promptModelSilentConsent,
            domainsMdocSignature = listOf("mdoc_no_user_auth"),
        )
        var documentsPresented = 0
        var errorRedirect: String? = null
        try {
            val redirect = withContext(JvmPromptModel.Builder().build()) {
                uriSchemePresentment(
                    source = source,
                    uri = link,
                    appId = null,
                    origin = null,
                    httpClientEngineFactory = engine,
                    onTelemetry = { documentsPresented = it.numDocumentsPresented },
                    onErrorRedirectUri = { errorRedirect = it },
                )
            }
            buildJsonObject {
                put("ok", true)
                put("documentsPresented", documentsPresented)
                put("redirect_uri", redirect?.let(::JsonPrimitive) ?: JsonNull)
            }
        } catch (e: Throwable) {
            if (e is CancellationException) throw e
            JsonObject(failure(e) + ("redirect_uri" to (errorRedirect?.let(::JsonPrimitive) ?: JsonNull)))
        }
    }
}
