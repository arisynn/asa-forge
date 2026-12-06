package com.asaforge.module

import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.trust.AfmodSignatureVerifier
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodBuilder
import com.asaforge.module.format.AfmodFormatException
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.registry.ModuleRegistryStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

class AfmodFormatAndRegistryTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun validDex() = "dex\n035\u0000SYNTHETIC_DEX_CONTENT".toByteArray()

    private fun validElf16k(): ByteArray {
        val bytes = ByteArray(128)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        bytes[0] = 0x7F; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2; b.putShort(18, 183); b.putLong(32, 64L); b.putShort(54, 56); b.putShort(56, 1)
        b.putInt(64, 1); b.putLong(64 + 48, 0x4000L)
        return bytes
    }

    @Test
    fun buildsParsesImportsAndReloadsSignedAfmod() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(kp.public.encoded))

        val afmod = AfmodBuilder.buildSignedAfmod(
            moduleId = "com.asaforge.mod.zero_rebuild",
            name = "Zero Rebuild Proof",
            version = "1.0.0",
            versionCode = 100,
            author = "Asa Forge",
            publisherId = "asaforge-official",
            description = "Proves offline import without rebuilding launcher.",
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            entryClass = "com.asaforge.samples.zerorebuild.ZeroRebuildModule",
            dexBytes = validDex(),
            nativeLibsArm64 = mapOf("libasa_test.so" to validElf16k()),
            defaultConfigJson = """{"enabled":true,"label":"ZeroRebuild"}""",
            publisherPrivateKey = kp.private,
            publisherPublicKeyDer = kp.public.encoded
        )

        val work = tempFolder.newFolder("reg")
        val trustStore = PublisherTrustStore(File(work, "pinned.txt"))
        val registry = ModuleRegistryStore(File(work, "registry"), trustStore)

        // First attempt must fail because publisher is not yet pinned
        try {
            registry.importAfmod(afmod, autoEnable = true, requireTrustedPublisher = true)
            fail("Expected SecurityException for unpinned publisher")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("not trusted"))
        }

        // Pin publisher fingerprint -> import succeeds as TRUSTED_USER_PINNED
        trustStore.pinPublisherFingerprint(fp)
        val parsed = registry.importAfmod(afmod, autoEnable = true, requireTrustedPublisher = true)
        assertEquals(PublisherTrustLevel.TRUSTED_USER_PINNED, parsed.signatureReport.trustLevel)
        assertEquals("com.asaforge.mod.zero_rebuild", parsed.manifest.moduleId)

        val loaded = registry.loadVerifiedPayloadsForTarget("com.asaforge.sandbox.basic")
        assertEquals(1, loaded.size)
        assertEquals("com.asaforge.mod.zero_rebuild", loaded.first().moduleId)
        assertTrue(loaded.first().nativeLibsArm64.containsKey("libasa_test.so"))
    }

    @Test(expected = AfmodFormatException::class)
    fun rejectsTamperedPayloadByteInsideSignedAfmod() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val afmod = AfmodBuilder.buildSignedAfmod(
            moduleId = "com.asaforge.mod.tamper_test",
            name = "Tamper Test",
            version = "1.0.0",
            versionCode = 1,
            author = "Test",
            publisherId = "test",
            description = "Test",
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            entryClass = "com.example.Mod",
            dexBytes = validDex(),
            publisherPrivateKey = kp.private,
            publisherPublicKeyDer = kp.public.encoded
        )

        // Tamper 1 byte of dex/module.dex while keeping manifest.json + signature untouched
        val tampered = ByteArrayOutputStream()
        ZipOutputStream(tampered).use { zout ->
            ZipInputStream(afmod.inputStream()).use { zin ->
                while (true) {
                    val e = zin.nextEntry ?: break
                    val data = zin.readBytes()
                    if (e.name == "dex/module.dex") {
                        data[data.lastIndex] = (data[data.lastIndex].toInt() xor 0xFF).toByte()
                    }
                    zout.putNextEntry(ZipEntry(e.name))
                    zout.write(data)
                    zout.closeEntry()
                    zin.closeEntry()
                }
            }
        }

        AfmodParser.parseAndVerify(
            afmodBytes = tampered.toByteArray(),
            builtinTrustedFingerprints = emptySet(),
            requireValidSignature = true
        )
    }
}
