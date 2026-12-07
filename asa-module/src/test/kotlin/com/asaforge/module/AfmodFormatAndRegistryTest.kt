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

    @Test
    fun negotiatesApiVersionRangesAndEnforcesMaxApiVersion() {
        // Legacy v1.0.0 module (min=1, max=1) negotiates cleanly to v1 on v1.1.0 runtime (1..2)
        assertEquals(1, com.asaforge.module.format.AfmodApiNegotiator.negotiate(1, 1, 1, 2))
        // New v2 module (min=2, max=2) negotiates to v2 on v1.1.0 runtime (1..2)
        assertEquals(2, com.asaforge.module.format.AfmodApiNegotiator.negotiate(2, 2, 1, 2))
        // Open-ended v1..null negotiates to highest supported (v2)
        assertEquals(2, com.asaforge.module.format.AfmodApiNegotiator.negotiate(1, null, 1, 2))

        // Old runtime (1..1) MUST reject API v2 module
        try {
            com.asaforge.module.format.AfmodApiNegotiator.negotiate(2, 2, 1, 1)
            fail("Expected AfmodFormatException when v1 runtime loads API v2 module")
        } catch (expected: AfmodFormatException) {
            assertTrue(expected.message!!.contains("Incompatible Asa API range"))
        }

        // Future runtime dropping v1 (2..3) MUST reject module with maxAsaApiVersion=1
        try {
            com.asaforge.module.format.AfmodApiNegotiator.negotiate(1, 1, 2, 3)
            fail("Expected AfmodFormatException when maxAsaApiVersion < supportedMin")
        } catch (expected: AfmodFormatException) {
            assertTrue(expected.message!!.contains("Incompatible Asa API range"))
        }

        // Invalid range (max < min) MUST be rejected
        try {
            com.asaforge.module.format.AfmodApiNegotiator.negotiate(2, 1, 1, 2)
            fail("Expected AfmodFormatException for max < min")
        } catch (expected: AfmodFormatException) {
            assertTrue(expected.message!!.contains("Invalid API range"))
        }
    }

    @Test
    fun rejectsRevokedPublisherOnReloadAfterUnpin() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(kp.public.encoded))
        val afmod = AfmodBuilder.buildSignedAfmod(
            moduleId = "com.asaforge.mod.revocation_test",
            name = "Revocation Test",
            version = "1.0.0",
            versionCode = 1,
            author = "Test",
            publisherId = "temp-pub",
            description = "Tests live trust re-verification after unpinning.",
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            entryClass = "com.example.RevokeMod",
            dexBytes = validDex(),
            publisherPrivateKey = kp.private,
            publisherPublicKeyDer = kp.public.encoded
        )
        val work = tempFolder.newFolder("revoke_reg")
        val trustStore = PublisherTrustStore(File(work, "pinned.txt"))
        val registry = ModuleRegistryStore(File(work, "registry"), trustStore)

        trustStore.pinPublisherFingerprint(fp)
        registry.importAfmod(afmod, autoEnable = true, requireTrustedPublisher = true)
        assertEquals(1, registry.loadVerifiedPayloadsForTarget("com.asaforge.sandbox.basic").size)

        // Revoke publisher -> cached registry metadata MUST NOT grant access on next packaging load!
        trustStore.unpinPublisherFingerprint(fp)
        try {
            registry.loadVerifiedPayloadsForTarget("com.asaforge.sandbox.basic", requireTrustedPublisher = true)
            fail("Expected SecurityException after revoking publisher from PublisherTrustStore")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("no longer trusted"))
        }
    }

    @Test
    fun buildsAndVerifiesSchemaV2AfmodWithLuaAndAssetsAndRejectsOnV1Runtime() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(kp.public.encoded))
        val afmodV2 = AfmodBuilder.buildSignedAfmod(
            moduleId = "com.asaforge.mod.lua_sample",
            name = "Lua Sample",
            version = "1.0.0",
            versionCode = 100,
            author = "Asa Forge",
            publisherId = "asaforge-official",
            description = "v2 module with LUA & ASSET payloads.",
            targetPackage = "com.asaforge.sandbox.lua",
            compatibleVersionCodes = listOf(1L),
            entryClass = "com.asaforge.samples.lua.SampleEntry",
            dexBytes = validDex(),
            luaScripts = mapOf("main.lua" to "return { ok = true }\n".toByteArray()),
            moduleAssets = mapOf("overlay_schema.json" to """{"title":"Test"}""".toByteArray()),
            requestedCapabilities = listOf("LUA_54", "OVERLAY_UI"),
            publisherPrivateKey = kp.private,
            publisherPublicKeyDer = kp.public.encoded
        )

        val parsed = AfmodParser.parseAndVerify(
            afmodBytes = afmodV2,
            builtinTrustedFingerprints = setOf(fp),
            requireValidSignature = true
        )
        assertEquals(2, parsed.manifest.schemaVersion)
        assertEquals(2, parsed.negotiatedApiVersion)
        assertTrue(parsed.modulePayload.luaScripts.containsKey("main.lua"))
        assertTrue(parsed.modulePayload.moduleAssets.containsKey("overlay_schema.json"))
        assertEquals(listOf("LUA_54", "OVERLAY_UI"), parsed.modulePayload.requestedCapabilities)

        // Simulated v1.0.0 runtime (supportedMaxApi = 1) MUST explicitly reject schema v2 module!
        try {
            AfmodParser.parseAndVerify(
                afmodBytes = afmodV2,
                builtinTrustedFingerprints = setOf(fp),
                requireValidSignature = true,
                supportedMinApi = 1,
                supportedMaxApi = 1
            )
            fail("Expected AfmodFormatException on v1 runtime loading v2 module")
        } catch (expected: AfmodFormatException) {
            assertTrue(expected.message!!.contains("schemaVersion 2"))
        }
    }

    @Test
    fun removeEntriesSupportsSafeAssetPathsAndRejectsProtectedOrCodePaths() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val pubDer = kp.public.encoded
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(pubDer))

        // 1. Valid exact relative paths (any APK directory or archive root) build, sign, and verify cleanly
        val validRemovals = listOf(
            "assets/banners/promo.png",
            "res/raw/intro_video.mp4",
            "lib/arm64-v8a/libunused.so",
            "custom_root_file.dat"
        )
        val afmodBytes = AfmodBuilder.buildSignedAfmod(
            moduleId = "com.asaforge.mod.asset_cleaner",
            name = "Asset Cleaner",
            version = "1.0.0",
            versionCode = 100,
            author = "Tester",
            publisherId = "pub-test",
            description = "Removes obsolete entries",
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            entryClass = "com.example.CleanMod",
            dexBytes = validDex(),
            removeEntries = validRemovals,
            minAsaApiVersion = 2,
            maxAsaApiVersion = 3,
            schemaVersion = 2,
            publisherPrivateKey = kp.private,
            publisherPublicKeyDer = pubDer
        )
        val parsed = AfmodParser.parseAndVerify(
            afmodBytes = afmodBytes,
            builtinTrustedFingerprints = setOf(fp),
            requireValidSignature = true
        )
        assertEquals(validRemovals, parsed.manifest.removeEntries)
        assertEquals(validRemovals, parsed.modulePayload.removeEntries)

        // 2. Unsafe paths (blank, traversal, wildcards, control chars, colons, empty/dot segments, slashes) MUST fail!
        val unsafePaths = listOf(
            "",
            "   ",
            "assets/../lib/arm64-v8a/libfoo.so",
            "assets/*.json",
            "assets/file?.txt",
            "/assets/leading_slash.txt",
            "assets/dir/",
            "assets\\backslash.txt",
            "assets//double_slash.txt",
            "assets/./dot.txt",
            "C:drive.txt",
            "assets/ctrl\u0007.txt",
            "assets/del\u007F.txt"
        )
        for (bad in unsafePaths) {
            try {
                AfmodBuilder.buildSignedAfmod(
                    moduleId = "com.asaforge.mod.bad_remove",
                    name = "Bad Remove",
                    version = "1.0.0",
                    versionCode = 1,
                    author = "Tester",
                    publisherId = "pub-test",
                    description = "Should fail",
                    targetPackage = "com.asaforge.sandbox.basic",
                    compatibleVersionCodes = listOf(1L),
                    entryClass = "com.example.BadMod",
                    dexBytes = validDex(),
                    removeEntries = listOf(bad),
                    minAsaApiVersion = 2,
                    maxAsaApiVersion = 3,
                    schemaVersion = 2,
                    publisherPrivateKey = kp.private,
                    publisherPublicKeyDer = pubDer
                )
                fail("Expected AfmodFormatException for unsafe removeEntries path '$bad'")
            } catch (_: AfmodFormatException) {
                // Expected!
            }
        }
    }
}
