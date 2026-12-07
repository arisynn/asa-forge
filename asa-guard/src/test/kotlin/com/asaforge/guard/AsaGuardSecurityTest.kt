package com.asaforge.guard

import com.asaforge.guard.policy.PolicyDecision
import com.asaforge.guard.policy.PolicyMode
import com.asaforge.guard.policy.TargetAuthorizationException
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.guard.security.Elf16KbValidator
import com.asaforge.guard.security.SafeZipGuard
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonException
import com.asaforge.guard.security.StrictJsonParser
import com.asaforge.guard.security.ZipSecurityException
import com.asaforge.guard.trust.AfmodSignatureVerifier
import com.asaforge.guard.trust.PublisherTrustLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AsaGuardSecurityTest {

    @Test
    fun targetAuthorizationIsOrthogonalToPublisherTrustAndRequiresRegistrationForThirdPartyApps() {
        val sampleUnregisteredPkg = "com.example.unregistered.game"
        assertTrue(TargetAuthorizationPolicy.isPatchAuthorized("com.asaforge.sandbox.basic"))
        assertTrue(TargetAuthorizationPolicy.isPatchAuthorized("com.asaforge.sandbox.split"))
        assertTrue(TargetAuthorizationPolicy.isPatchAuthorized("com.asaforge.sandbox.lua"))
        assertFalse(TargetAuthorizationPolicy.isPatchAuthorized(sampleUnregisteredPkg))
        assertEquals(PolicyMode.READ_ONLY_INSPECT, TargetAuthorizationPolicy.evaluateMode(sampleUnregisteredPkg))
        assertEquals(PolicyMode.READ_ONLY_INSPECT, TargetAuthorizationPolicy.evaluateMode("com.unknown.retail"))

        val launcherTargets = TargetAuthorizationPolicy.getLauncherAuthorizedProfiles().map { it.packageName }
        assertTrue(launcherTargets.contains("com.asaforge.sandbox.basic"))
        assertTrue(launcherTargets.contains("com.asaforge.sandbox.split"))
        assertTrue(launcherTargets.contains("com.asaforge.sandbox.lua"))
        assertFalse(launcherTargets.contains(sampleUnregisteredPkg))

        try {
            TargetAuthorizationPolicy.assertPatchAuthorized(sampleUnregisteredPkg)
            fail("Expected TargetAuthorizationException for unregistered package $sampleUnregisteredPkg")
        } catch (e: TargetAuthorizationException) {
            assertEquals(TargetStatus.UNSUPPORTED, e.status)
            assertEquals(PolicyDecision.DENY_UNREGISTERED, e.policyDecision)
            assertTrue(e.message!!.contains("No TargetDescriptor registered"))
        }

        // Verify BUILTIN_PROFILES contains ONLY Asa Forge's own test sandboxes (zero hardcoded third-party apps)
        assertTrue(
            TargetAuthorizationPolicy.BUILTIN_PROFILES.all {
                it.packageName.startsWith("com.asaforge.") || it.packageName == TargetAuthorizationPolicy.LEGACY_WILDRE_TARGET_PACKAGE
            }
        )
    }

    @Test
    fun launcherManifestQueriesCoversAllBuiltinTargetProfiles() {
        val manifestFile = listOf(
            File("../asa-launcher/src/main/AndroidManifest.xml"),
            File("asa-launcher/src/main/AndroidManifest.xml")
        ).firstOrNull { it.exists() }
            ?: error("Could not locate asa-launcher/src/main/AndroidManifest.xml from ${File(".").absolutePath}")

        val xml = manifestFile.readText(StandardCharsets.UTF_8)
        assertFalse(
            "Launcher manifest must never declare INTERNET permission",
            xml.contains("android.permission.INTERNET")
        )
        assertFalse(
            "Launcher manifest must never declare broad QUERY_ALL_PACKAGES permission",
            xml.contains("android.permission.QUERY_ALL_PACKAGES")
        )
        for (profile in TargetAuthorizationPolicy.BUILTIN_PROFILES) {
            assertTrue(
                "AndroidManifest <queries> must declare '${profile.packageName}' for Android 11-16 package visibility",
                xml.contains("""android:name="${profile.packageName}"""")
            )
        }
    }

    @Test(expected = ZipSecurityException::class)
    fun rejectsZipSlipPathTraversal() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("../../keystore/asaforge_local.p12"))
            z.write("evil".toByteArray())
            z.closeEntry()
        }
        SafeZipGuard.readValidatedEntries(ByteArrayInputStream(baos.toByteArray()))
    }

    @Test(expected = ZipSecurityException::class)
    fun rejectsZipBombExceedingTotalUncompressedCap() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("dex/bomb.dex"))
            z.write(ByteArray(1024 * 1024) { 0 }) // 1 MB of zeros compresses tiny -> high ratio & over 512KB cap
            z.closeEntry()
        }
        SafeZipGuard.readValidatedEntries(
            ByteArrayInputStream(baos.toByteArray()),
            maxTotalUncompressedBytes = 512L * 1024L
        )
    }

    @Test(expected = ZipSecurityException::class)
    fun rejectsDuplicateZipEntrySmuggling() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("dex/module.dex"))
            z.write("first".toByteArray())
            z.closeEntry()
            z.putNextEntry(ZipEntry("DEX/MODULE.DEX"))
            z.write("second".toByteArray())
            z.closeEntry()
        }
        SafeZipGuard.readValidatedEntries(ByteArrayInputStream(baos.toByteArray()))
    }

    @Test(expected = StrictJsonException::class)
    fun rejectsDuplicateJsonKeysInManifest() {
        val dupJson = """{"moduleId":"a","moduleId":"b"}""".toByteArray(StandardCharsets.UTF_8)
        StrictJsonParser.parseObject(dupJson)
    }

    @Test
    fun ed25519VerifiesExactRawManifestAndRejectsTampering() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val rawManifest = """{"schemaVersion":1,"moduleId":"com.asaforge.mod.test"}""".toByteArray(StandardCharsets.UTF_8)
        val sig = AfmodSignatureVerifier.signRawManifestBytes(rawManifest, kp.private)
        val pubBytes = kp.public.encoded
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(pubBytes))

        val ok = AfmodSignatureVerifier.verifyRawManifestBytes(
            rawManifestBytes = rawManifest,
            signatureBase64Bytes = sig,
            publicKeyEncoded = pubBytes,
            builtinTrustedFingerprints = setOf(fp)
        )
        assertTrue(ok.signatureValid)
        assertEquals(PublisherTrustLevel.TRUSTED_BUILTIN, ok.trustLevel)

        val tampered = rawManifest.copyOf().also { it[it.lastIndex - 2] = 'X'.code.toByte() }
        val bad = AfmodSignatureVerifier.verifyRawManifestBytes(tampered, sig, pubBytes, setOf(fp))
        assertFalse(bad.signatureValid)
        assertEquals(PublisherTrustLevel.INVALID_SIGNATURE, bad.trustLevel)
    }

    @Test
    fun elf16KbValidatorAccepts16KbAndRejects4Kb() {
        val elf16k = buildSyntheticElf64Arm64(loadAlign = 0x4000L)
        val ok = Elf16KbValidator.validate(elf16k)
        assertTrue(ok.validArm64)
        assertTrue(ok.aligned16Kb)

        val elf4k = buildSyntheticElf64Arm64(loadAlign = 0x1000L)
        val bad = Elf16KbValidator.validate(elf4k)
        assertTrue(bad.validArm64)
        assertFalse(bad.aligned16Kb)
    }

    @Test
    fun elfDependencyInspectorExtractsDtNeededEntries() {
        // Build minimal ELF64 ARM64 with PT_LOAD + PT_DYNAMIC + DT_STRTAB + 2 DT_NEEDED entries
        val strtabBytes = "\u0000liblog.so\u0000libc.so\u0000".toByteArray(StandardCharsets.UTF_8)
        val bytes = ByteArray(512)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        bytes[0] = 0x7F; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELF64
        b.putShort(18, 183) // EM_AARCH64
        b.putLong(32, 64L)  // e_phoff
        b.putShort(54, 56)  // e_phentsize
        b.putShort(56, 2)   // e_phnum = 2 (PT_LOAD + PT_DYNAMIC)

        // Program header 0: PT_LOAD covering [0..512) at vaddr 0
        b.putInt(64, 1)          // p_type = PT_LOAD
        b.putLong(64 + 8, 0L)    // p_offset
        b.putLong(64 + 16, 0L)   // p_vaddr
        b.putLong(64 + 32, 512L) // p_filesz
        b.putLong(64 + 48, 0x4000L) // p_align = 16 KB

        // Program header 1: PT_DYNAMIC at offset 256, size 64 (4 entries * 16 bytes)
        b.putInt(120, 2)         // p_type = PT_DYNAMIC
        b.putLong(120 + 8, 256L) // p_offset
        b.putLong(120 + 16, 256L)
        b.putLong(120 + 32, 64L) // p_filesz

        // Write DT_STRTAB at offset 384
        System.arraycopy(strtabBytes, 0, bytes, 384, strtabBytes.size)

        // Dynamic table at offset 256
        b.putLong(256, 5L);  b.putLong(264, 384L) // DT_STRTAB = 384
        b.putLong(272, 10L); b.putLong(280, strtabBytes.size.toLong()) // DT_STRSZ
        b.putLong(288, 1L);  b.putLong(296, 1L)   // DT_NEEDED -> "liblog.so"
        b.putLong(304, 1L);  b.putLong(312, 11L)  // DT_NEEDED -> "libc.so"

        val deps = Elf16KbValidator.extractDtNeeded(bytes)
        assertEquals(listOf("liblog.so", "libc.so"), deps)
    }

    private fun buildSyntheticElf64Arm64(loadAlign: Long): ByteArray {
        val bytes = ByteArray(128)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        bytes[4] = 2 // ELF64
        b.putShort(18, 183) // EM_AARCH64
        b.putLong(32, 64L)  // e_phoff
        b.putShort(54, 56)  // e_phentsize
        b.putShort(56, 1)   // e_phnum
        b.putInt(64, 1)     // PT_LOAD
        b.putLong(64 + 48, loadAlign)
        return bytes
    }
}
