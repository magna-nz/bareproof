package bareproof.interop.stub

/* SPEC.md sections 2, 3 and 9: making a credential and checking a presentation of it. */

import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint

/** One yes/no fact an issuer can put in a credential. The namespace is the docType. */
data class Fact(val configId: String, val docType: String, val element: String)

val OVER_18 = Fact("age_over_18", "eu.europa.ec.av.1", "age_over_18")

private fun map(vararg entries: Pair<Any, DataItem>): DataItem = CborMap(
    entries.associate { (key, value) ->
        val item: DataItem = when (key) {
            is String -> Tstr(key)
            is Int -> if (key >= 0) Uint(key.toULong()) else Nint((-key).toULong())
            else -> error("key")
        }
        item to value
    }.toMutableMap()
)

private fun array(vararg items: DataItem): DataItem = CborArray(items.toMutableList())

private fun embedded(item: DataItem): DataItem = Tagged(24, Bstr(Cbor.encode(item)))

private val PROTECTED = Cbor.encode(map(1 to Nint(49u)))

private fun signatureInput(payload: ByteArray) =
    Cbor.encode(array(Tstr("Signature1"), Bstr(PROTECTED), Bstr(ByteArray(0)), Bstr(payload)))

/** IssuerSigned for [deviceKey], signed by [issuer], with the dates given in Unix seconds. */
fun issuerSigned(
    fact: Fact,
    deviceKey: ByteArray,
    issuer: MlDsaKey,
    certificate: ByteArray,
    signed: Long,
    validUntil: Long,
): ByteArray {
    val item = embedded(
        map(
            "digestID" to Uint(0u),
            "random" to Bstr(randomBytes(32)),
            "elementIdentifier" to Tstr(fact.element),
            "elementValue" to Simple.TRUE,
        )
    )
    fun date(seconds: Long) = Tagged(0, Tstr(java.time.Instant.ofEpochSecond(seconds).toString()))
    val mso = map(
        "version" to Tstr("1.0"),
        "digestAlgorithm" to Tstr("SHA-256"),
        "docType" to Tstr(fact.docType),
        "valueDigests" to map(fact.docType to map(0 to Bstr(sha256(Cbor.encode(item))))),
        "deviceKeyInfo" to map("deviceKey" to map(1 to Uint(7u), 3 to Nint(49u), -1 to Bstr(deviceKey))),
        "validityInfo" to map("signed" to date(signed), "validFrom" to date(signed), "validUntil" to date(validUntil)),
    )
    val payload = Cbor.encode(embedded(mso))
    return Cbor.encode(
        map(
            "nameSpaces" to map(fact.docType to array(item)),
            "issuerAuth" to array(
                Bstr(PROTECTED), map(33 to Bstr(certificate)), Bstr(payload), Bstr(issuer.sign(signatureInput(payload))),
            ),
        )
    )
}

private fun DataItem.keys(): Set<String> = asMap.keys.map {
    when (it) {
        is Tstr -> it.asTstr
        else -> it.asNumber.toString()
    }
}.toSet()

private fun DataItem.exactly(what: String, vararg names: String) =
    need(keys() == names.toSet(), "profile") { "$what has ${keys()}" }

private fun DataItem.content(): DataItem {
    need(this is Tagged && tagNumber == 24L, "profile") { "not tag 24" }
    return Cbor.decode((this as Tagged).taggedItem.asBstr)
}

fun sessionTranscript(clientId: String, nonce: String, thumbprint: ByteArray?, responseUri: String): DataItem {
    val info = array(Tstr(clientId), Tstr(nonce), thumbprint?.let(::Bstr) ?: Simple.NULL, Tstr(responseUri))
    return array(Simple.NULL, Simple.NULL, array(Tstr("OpenID4VPHandover"), Bstr(sha256(Cbor.encode(info)))))
}

/** Checks one DeviceResponse and returns the device key it was signed with. */
fun verifyPresentation(
    response: ByteArray,
    fact: Fact,
    trustedCertificate: ByteArray,
    issuerPublicKey: ByteArray,
    transcript: DataItem,
    now: Long,
): ByteArray {
    val top = Cbor.decode(response)
    top.exactly("DeviceResponse", "version", "documents", "status")
    need(top["version"].asTstr == "1.0" && top["status"].asNumber == 0L, "profile") { "version or status" }
    val document = top["documents"].asArray.single()
    document.exactly("Document", "docType", "issuerSigned", "deviceSigned")
    need(document["docType"].asTstr == fact.docType, "claim") { "docType ${document["docType"].asTstr}" }

    val issuerSigned = document["issuerSigned"]
    issuerSigned.exactly("IssuerSigned", "nameSpaces", "issuerAuth")
    issuerSigned["nameSpaces"].exactly("nameSpaces", fact.docType)
    val item = issuerSigned["nameSpaces"][fact.docType].asArray.single()
    val content = item.content()
    content.exactly("IssuerSignedItem", "digestID", "random", "elementIdentifier", "elementValue")
    need(content["elementIdentifier"].asTstr == fact.element, "claim") { "element ${content["elementIdentifier"].asTstr}" }
    need(content["elementValue"] == Simple.TRUE, "claim") { "value is not true" }

    val (protected, unprotected, payload, signature) = issuerSigned["issuerAuth"].asArray
    need(protected.asBstr.contentEquals(PROTECTED), "profile") { "issuer protected header" }
    unprotected.exactly("issuer unprotected header", "33")
    val certificate = unprotected.asMap.values.single().asBstr
    need(certificate.contentEquals(trustedCertificate), "trust") { "certificate is not the trusted one" }
    need(verifyMlDsa(issuerPublicKey, signatureInput(payload.asBstr), signature.asBstr), "issuer_signature") { "bad" }

    val mso = Cbor.decode(payload.asBstr).content()
    mso.exactly("MSO", "version", "digestAlgorithm", "docType", "valueDigests", "deviceKeyInfo", "validityInfo")
    need(mso["docType"].asTstr == fact.docType, "profile") { "MSO docType" }
    val digest = mso["valueDigests"][fact.docType].asMap.values.single().asBstr
    need(digest.contentEquals(sha256(Cbor.encode(item))), "digest") { "item digest" }
    fun date(name: String) = java.time.Instant.parse((mso["validityInfo"][name] as Tagged).taggedItem.asTstr).epochSecond
    need(now >= date("validFrom") && now < date("validUntil"), "validity") { "outside validity" }
    val deviceKey = mso["deviceKeyInfo"]["deviceKey"].asMap.entries.single { it.key == Nint(1u) }.value.asBstr

    val deviceSigned = document["deviceSigned"]
    deviceSigned.exactly("DeviceSigned", "nameSpaces", "deviceAuth")
    need(deviceSigned["nameSpaces"].content().asMap.isEmpty(), "profile") { "device claims" }
    deviceSigned["deviceAuth"].exactly("DeviceAuth", "deviceSignature")
    val (deviceProtected, deviceUnprotected, devicePayload, deviceSignature) =
        deviceSigned["deviceAuth"]["deviceSignature"].asArray
    need(deviceProtected.asBstr.contentEquals(PROTECTED), "profile") { "device protected header" }
    need(deviceUnprotected.asMap.isEmpty() && devicePayload == Simple.NULL, "profile") { "device header or payload" }
    val authentication = embedded(
        array(Tstr("DeviceAuthentication"), transcript, Tstr(fact.docType), deviceSigned["nameSpaces"])
    )
    need(
        verifyMlDsa(deviceKey, signatureInput(Cbor.encode(authentication)), deviceSignature.asBstr),
        "device_signature",
    ) { "bad" }
    return deviceKey
}
