package bareproof.interop

import java.io.File
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/** Proves the harness runs the published Multipaz, not a local build or a copy of its source. */
class PublishedLibraryTest {
    private fun jarOf(type: Class<*>) = File(type.protectionDomain.codeSource.location.toURI())

    @Test
    fun `multipaz classes come from the published 0_103_0 jar`() {
        val classes = listOf(
            org.multipaz.mdoc.response.DeviceResponse::class.java,
            org.multipaz.mdoc.credential.KeyBoundMdocCredential::class.java,
            org.multipaz.verification.VerificationUtil::class.java,
            org.multipaz.cose.Cose::class.java,
            org.multipaz.crypto.Crypto::class.java,
        )
        val jar = classes.map { jarOf(it) }.distinct().single()
        assertEquals("multipaz-jvm-0.103.0.jar", jar.name)
        // Gradle's download cache: group/artifact/version/<sha1>/file.
        assertEquals("0.103.0", jar.parentFile.parentFile.name)
        assertEquals("org.multipaz", jar.parentFile.parentFile.parentFile.parentFile.name)
        assertEquals(MULTIPAZ_SHA256, sha256(jar.readBytes()).hex())
    }

    @Test
    fun `bouncycastle is the pinned 1_83`() {
        val jar = jarOf(org.bouncycastle.pqc.crypto.mldsa.MLDSASigner::class.java)
        assertEquals("bcprov-jdk18on-1.83.jar", jar.name)
    }

    private companion object {
        const val MULTIPAZ_SHA256 = "fd1c5878a6f835f2428d27e223d74b18fec585a5256ca51d278750b6f7a76a77"
    }
}
