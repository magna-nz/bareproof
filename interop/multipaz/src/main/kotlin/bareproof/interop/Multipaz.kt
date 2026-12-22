package bareproof.interop

import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import org.multipaz.cbor.DataItem
import org.multipaz.openid.vp.AuthorizationRequest

/**
 * The `SessionTranscript` as Multipaz computes it for this unencrypted `direct_post` request.
 * Goes through Multipaz's own request parser, so the handover code under test is the wallet's.
 */
suspend fun multipazSessionTranscript(case: Case): DataItem {
    val request = AuthorizationRequest.fromJson(
        buildJsonObject {
            put("response_type", "vp_token")
            put("response_mode", "direct_post")
            put("client_id", case.clientId)
            put("response_uri", case.responseUri)
            put("nonce", case.nonce)
            put("aud", "https://self-issued.me/v2")
            putJsonObject("dcql_query") {
                putJsonArray("credentials") {
                    add(buildJsonObject {
                        put("id", "proof")
                        put("format", "mso_mdoc")
                        putJsonObject("meta") { put("doctype_value", case.docType) }
                        putJsonArray("claims") {
                            add(buildJsonObject {
                                putJsonArray("path") {
                                    add(case.namespace)
                                    add(case.element)
                                }
                                put("intent_to_retain", false)
                            })
                        }
                    })
                }
            }
        }
    )
    return request.computeSessionTranscript()
}
