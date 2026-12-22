package bareproof.interop.stub

/*
 * The stub server's own reading and writing of JOSE, COSE and CBOR, from SPEC.md. Signatures use
 * BouncyCastle and the JDK directly, so that Multipaz is not checking its own work. Only CBOR
 * encoding and decoding is borrowed from Multipaz.
 */

import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.bouncycastle.crypto.params.ParametersWithContext
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPrivateKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner

/** A check the stub made and the caller failed. [error] is the protocol's error code. */
class Refused(val error: String, val reason: String, val status: Int = 400) : Exception("$error: $reason")

fun need(condition: Boolean, error: String, reason: () -> String) {
    if (!condition) throw Refused(error, reason())
}

private val random = SecureRandom()

fun randomBytes(size: Int) = ByteArray(size).also(random::nextBytes)

fun b64(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

fun unb64(text: String): ByteArray {
    require('=' !in text) { "base64url must not be padded" }
    return Base64.getUrlDecoder().decode(text)
}

fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

fun hmac(key: ByteArray, data: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

fun JsonObject.text(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content

fun json(text: String): JsonObject = Json.parseToJsonElement(text).jsonObject

class MlDsaKey(val seed: ByteArray = randomBytes(32)) {
    private val private = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed)
    val public: ByteArray = private.publicKeyParameters.encoded

    fun sign(data: ByteArray): ByteArray {
        val signer = MLDSASigner()
        signer.init(true, ParametersWithContext(private, ByteArray(0)))
        signer.update(data, 0, data.size)
        return signer.generateSignature()
    }
}

fun verifyMlDsa(public: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
    if (public.size != 1952 || signature.size != 3309) return false
    val signer = MLDSASigner()
    signer.init(false, ParametersWithContext(MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, public), ByteArray(0)))
    signer.update(data, 0, data.size)
    return signer.verifySignature(signature)
}

/** A compact JWS signed by the key in its own `jwk` header. */
class SignedJwt(val header: JsonObject, val claims: JsonObject, val key: ByteArray) {
    /** SPEC.md section 5. */
    val thumbprint: String = b64(sha256("""{"alg":"ML-DSA-65","kty":"AKP","pub":"${b64(key)}"}""".encodeToByteArray()))
}

fun verifyJwt(compact: String, type: String, error: String, status: Int = 400): SignedJwt {
    fun refuse(reason: String): Nothing = throw Refused(error, "$type: $reason", status)
    val parts = compact.split('.')
    if (parts.size != 3) refuse("not three parts")
    val header = json(unb64(parts[0]).decodeToString())
    if (header.text("alg") != "ML-DSA-65") refuse("alg is ${header["alg"]}")
    if (header.text("typ") != type) refuse("typ is ${header["typ"]}")
    if ("crit" in header) refuse("crit")
    val jwk = header["jwk"] as? JsonObject ?: refuse("no jwk")
    if (jwk.text("kty") != "AKP" || jwk.text("alg") != "ML-DSA-65" || "priv" in jwk) refuse("bad jwk")
    val key = unb64(jwk.text("pub") ?: refuse("no pub"))
    if (!verifyMlDsa(key, "${parts[0]}.${parts[1]}".encodeToByteArray(), unb64(parts[2]))) refuse("bad signature")
    return SignedJwt(header, json(unb64(parts[1]).decodeToString()), key)
}

fun signJwt(header: JsonObject, claims: JsonObject, key: MlDsaKey): String {
    val input = "${b64(header.toString().encodeToByteArray())}.${b64(claims.toString().encodeToByteArray())}"
    return "$input.${b64(key.sign(input.encodeToByteArray()))}"
}

/** The per-request P-256 key of SPEC.md section 7, "Encrypted answers". */
class AnswerKey {
    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val x = b64(fixed((pair.public as ECPublicKey).w.affineX))
    private val y = b64(fixed((pair.public as ECPublicKey).w.affineY))
    val kid = "1"

    val jwk: JsonObject = buildJsonObject {
        put("kty", "EC"); put("crv", "P-256"); put("x", x); put("y", y)
        put("use", "enc"); put("alg", "ECDH-ES"); put("kid", kid)
    }
    val thumbprint: ByteArray = sha256("""{"crv":"P-256","kty":"EC","x":"$x","y":"$y"}""".encodeToByteArray())

    fun decrypt(compact: String): ByteArray {
        val parts = compact.split('.')
        need(parts.size == 5 && parts[1].isEmpty(), "invalid_request") { "not a direct ECDH-ES JWE" }
        val header = json(unb64(parts[0]).decodeToString())
        need(header.text("alg") == "ECDH-ES" && header.text("enc") == "A256GCM", "invalid_request") { "alg or enc: $header" }
        need(header.text("kid") == kid, "invalid_request") { "kid: $header" }
        need("zip" !in header, "invalid_request") { "zip" }
        val epk = header["epk"]!!.jsonObject
        need(epk.text("kty") == "EC" && epk.text("crv") == "P-256", "invalid_request") { "epk curve" }
        val private = pair.private as ECPrivateKey
        val params: ECParameterSpec = AlgorithmParameters.getInstance("EC")
            .apply { init(ECGenParameterSpec("secp256r1")) }.getParameterSpec(ECParameterSpec::class.java)
        val point = ECPoint(BigInteger(1, unb64(epk.text("x")!!)), BigInteger(1, unb64(epk.text("y")!!)))
        need(onCurve(point, params), "invalid_request") { "epk is not on P-256" }
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(private)
        agreement.doPhase(KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(point, params)), true)
        val shared = agreement.generateSecret()
        fun lengthPrefixed(bytes: ByteArray) = int32(bytes.size) + bytes
        val info = lengthPrefixed("A256GCM".encodeToByteArray()) +
            lengthPrefixed(header.text("apu")?.let(::unb64) ?: ByteArray(0)) +
            lengthPrefixed(header.text("apv")?.let(::unb64) ?: ByteArray(0)) + int32(256)
        val content = sha256(int32(1) + shared + info)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(content, "AES"), GCMParameterSpec(128, unb64(parts[2])))
        cipher.updateAAD(parts[0].encodeToByteArray())
        return cipher.doFinal(unb64(parts[3]) + unb64(parts[4]))
    }

    private fun onCurve(point: ECPoint, params: ECParameterSpec): Boolean {
        val p = (params.curve.field as java.security.spec.ECFieldFp).p
        val x = point.affineX
        val y = point.affineY
        if (x >= p || y >= p) return false
        return y.modPow(BigInteger.TWO, p) == (x.pow(3) + params.curve.a * x + params.curve.b).mod(p)
    }

    private fun fixed(value: BigInteger): ByteArray {
        val bytes = value.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else it }
        return ByteArray(32 - bytes.size) + bytes
    }

    private fun int32(value: Int) = byteArrayOf((value ushr 24).toByte(), (value ushr 16).toByte(), (value ushr 8).toByte(), value.toByte())
}
