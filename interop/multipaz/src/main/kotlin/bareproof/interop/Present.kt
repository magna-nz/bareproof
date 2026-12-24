package bareproof.interop

import io.ktor.client.engine.HttpClientEngineFactory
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

/**
 * Answers an `openid4vp://` request link with Multipaz's `uriSchemePresentment` and silent consent.
 *
 * With [singleUse] it deletes each credential before it sends the answer, as a wallet must. Without, it
 * shows what Multipaz does by itself.
 */
suspend fun present(link: String, walletDir: File, net: Net, singleUse: Boolean = false): JsonObject = Engine(net).use { engine ->
    withWallet(walletDir, create = false) { wallet ->
        if (singleUse) presentOnce(link, wallet, engine) else answer(link, wallet, engine)
    }
}

private suspend fun presentOnce(link: String, wallet: Wallet, engine: Engine): JsonObject {
    val deleteUsedAndSave = suspend {
        deleteUsed(wallet.store)
        wallet.save()
    }
    // An earlier answer may have been cut off after its use was counted and before the deletion.
    deleteUsedAndSave()
    return answer(link, wallet, BeforePost(engine, deleteUsedAndSave))
}

internal suspend fun answer(link: String, wallet: Wallet, engine: HttpClientEngineFactory<*>): JsonObject {
    val source = SimplePresentmentSource(
        documentStore = wallet.store,
        documentTypeRepository = DocumentTypeRepository(),
        showConsentPromptFn = ::promptModelSilentConsent,
        domainsMdocSignature = listOf("mdoc_no_user_auth"),
    )
    var documentsPresented = 0
    var errorRedirect: String? = null
    return try {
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
