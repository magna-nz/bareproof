package bareproof.interop

import java.io.File
import kotlin.time.Instant
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/** The file names shared with the .NET side. */
object Files {
    const val ISSUER_SIGNED = "issuer-signed.cbor"
    const val DEVICE_RESPONSE = "device-response.cbor"
    const val ISSUER_CERT = "issuer-cert.der"
    const val DEVICE_PUBLIC = "device-public.bin"
    const val SESSION_TRANSCRIPT = "session-transcript.cbor"
    const val CASE = "case.json"

    val ALL = listOf(ISSUER_SIGNED, DEVICE_RESPONSE, ISSUER_CERT, DEVICE_PUBLIC, SESSION_TRANSCRIPT, CASE)
}

/** `case.json`: what the two sides agreed on, outside the signed bytes. */
data class Case(
    val docType: String,
    val namespace: String,
    val element: String,
    val signed: Instant,
    val validFrom: Instant,
    val validUntil: Instant,
    val clientId: String,
    val nonce: String,
    val responseUri: String,
    /** Optional. The time to verify at, so that fixed sample files do not go stale. */
    val verifyAt: Instant?,
) {
    fun toJson(): String = Json { prettyPrint = true }.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
            put("docType", docType)
            put("namespace", namespace)
            put("element", element)
            put("signed", signed.toString())
            put("validFrom", validFrom.toString())
            put("validUntil", validUntil.toString())
            put("client_id", clientId)
            put("nonce", nonce)
            put("response_uri", responseUri)
            verifyAt?.let { put("verifyAt", it.toString()) }
        },
    ) + "\n"

    companion object {
        fun read(dir: File): Case {
            val json = Json.parseToJsonElement(File(dir, Files.CASE).readText()).jsonObject
            fun text(name: String): String {
                val value = json[name] ?: throw IllegalArgumentException("case.json is missing '$name'")
                require(value is JsonPrimitive && value.isString) { "case.json '$name' is not a string" }
                return value.content
            }
            fun time(name: String) = Instant.parse(text(name))
            return Case(
                docType = text("docType"),
                namespace = text("namespace"),
                element = text("element"),
                signed = time("signed"),
                validFrom = time("validFrom"),
                validUntil = time("validUntil"),
                clientId = text("client_id"),
                nonce = text("nonce"),
                responseUri = text("response_uri"),
                verifyAt = if ("verifyAt" in json) time("verifyAt") else null,
            )
        }

        /** The fixed inputs used by `produce`. 2026-12-21 is a Monday; two weeks' lifetime. */
        val SAMPLE = Case(
            docType = "eu.europa.ec.av.1",
            namespace = "eu.europa.ec.av.1",
            element = "age_over_18",
            signed = Instant.parse("2026-12-21T00:00:00Z"),
            validFrom = Instant.parse("2026-12-21T00:00:00Z"),
            validUntil = Instant.parse("2027-01-11T00:00:00Z"),
            clientId = "x509_san_dns:shop.example",
            nonce = "bXVsdGlwYXotaGFybmVzcy1maXhlZC1ub25jZS0wMDE",
            responseUri = "https://shop.example/bareproof/response",
            verifyAt = Instant.parse("2026-12-22T12:00:00Z"),
        )
    }
}
