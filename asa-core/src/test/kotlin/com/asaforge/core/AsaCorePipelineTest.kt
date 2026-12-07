package com.asaforge.core

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.AxmlManifestParser
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.packager.AlignedApkZipWriter
import com.asaforge.core.packager.HostNativeLibraryCollisionException
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.packager.PackagingCompatibilityException
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.AuthorizationStatus
import com.asaforge.guard.policy.EvidenceStage
import com.asaforge.guard.policy.HostContractType
import com.asaforge.guard.policy.PolicyDecision
import com.asaforge.guard.policy.ScopePolicyViolationException
import com.asaforge.guard.policy.SignalConfidence
import com.asaforge.guard.policy.TargetAuthorizationException
import com.asaforge.guard.policy.TargetDescriptor
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.module.model.AsaModulePayload
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

class AsaCorePipelineTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun patchesTwoSimultaneousModulesFromCleanBaselineWithoutAccumulation() {
        val workDir = tempFolder.newFolder("multi_e2e")
        val inputBase = File(workDir, "sandbox_basic_unpatched.apk")
        val axml = buildSyntheticAxml(
            packageName = "com.asaforge.sandbox.basic",
            versionName = "1.0.0",
            versionCode = 1,
            factoryName = "com.asaforge.sandbox.basic.SandboxBasicComponentFactory"
        )
        AlignedApkZipWriter(inputBase.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
            w.writeEntry("resources.arsc", ByteArray(64) { 0x33 }, storeUncompressed = true)
        }

        val vault = File(workDir, "baselines")
        val signer = SigningManager(File(workDir, "asaforge.p12"))
        val bridgeDex = "dex\n035\u0000BRIDGE".toByteArray()

        val mod1 = AsaModulePayload(
            moduleId = "com.asaforge.mod.hello_native",
            name = "Hello Native",
            version = "1.0.0",
            versionCode = 100,
            targetPackage = "com.asaforge.sandbox.basic",
            entryClassName = "com.asaforge.samples.hello.HelloNativeModule",
            dexBytes = "dex\n035\u0000MOD1".toByteArray(),
            nativeLibsArm64 = mapOf("libasa_hello.so" to buildSyntheticElf64Arm64(0x4000L))
        )
        val mod2 = AsaModulePayload(
            moduleId = "com.asaforge.mod.config_overlay",
            name = "Config Overlay",
            version = "1.0.0",
            versionCode = 100,
            targetPackage = "com.asaforge.sandbox.basic",
            entryClassName = "com.asaforge.samples.overlay.ConfigOverlayModule",
            dexBytes = "dex\n035\u0000MOD2".toByteArray(),
            defaultConfigJson = """{"badgeText":"AsaForge Live","accentHex":"#8D38FC"}"""
        )

        val res1 = CleanBaselineVault.resolveOrCapture(
            "com.asaforge.sandbox.basic",
            SplitApkManager.resolveFromFiles(listOf(inputBase)),
            vault
        )
        assertTrue(res1.capturedFresh)

        val out1 = MultiModulePackager.patchAndSignMultiModule(
            cleanBaselineSplitSet = res1.splitSet,
            bridgeRuntimeDexBytes = bridgeDex,
            modules = listOf(mod1, mod2),
            outputDir = File(workDir, "out1"),
            signingManager = signer,
            enforcePublisherTrust = false
        )
        assertTrue(out1.verifiedByApkVerifier)
        assertEquals("classes2.dex", out1.bridgeDexName)
        assertEquals("classes3.dex", out1.moduleDexById[mod1.moduleId])
        assertEquals("classes4.dex", out1.moduleDexById[mod2.moduleId])

        val inspected = ApkInspector.inspectSingle(out1.signedSplitSet.baseApk)
        assertEquals(MultiModulePackager.ASA_BRIDGE_FACTORY_CLASS, inspected.manifest.appComponentFactory)
        assertEquals(listOf(mod1.moduleId, mod2.moduleId), inspected.deployedModuleIds)
        assertTrue(inspected.signing.verified)

        // Second repack (disabling mod2) MUST reuse Clean Baseline -> classes2.dex + classes3.dex ONLY!
        val res2 = CleanBaselineVault.resolveOrCapture("com.asaforge.sandbox.basic", out1.signedSplitSet, vault)
        assertTrue(!res2.capturedFresh)
        val out2 = MultiModulePackager.patchAndSignMultiModule(
            cleanBaselineSplitSet = res2.splitSet,
            bridgeRuntimeDexBytes = bridgeDex,
            modules = listOf(mod1),
            outputDir = File(workDir, "out2"),
            signingManager = signer,
            enforcePublisherTrust = false
        )
        val inspected2 = ApkInspector.inspectSingle(out2.signedSplitSet.baseApk)
        assertEquals(listOf("classes.dex", "classes2.dex", "classes3.dex"), inspected2.splits.first().dexEntries)
        assertEquals(listOf(mod1.moduleId), inspected2.deployedModuleIds)

        // Third repack when target is uninstalled (installedSplitSet = null) MUST still reuse locked Clean Baseline
        val res3 = CleanBaselineVault.resolveOrCapture("com.asaforge.sandbox.basic", null, vault)
        assertTrue(!res3.capturedFresh)
        assertTrue(res3.splitSet.baseApk.exists())
    }

    @Test
    fun unregisteredThirdPartyAppFailsOnAuthorizationNotHardcodedTechnicalBarrier() {
        val sampleThirdPartyPkg = "com.example.thirdparty.game"
        val workDir = tempFolder.newFolder("unregistered_third_party")
        val mockApk = File(workDir, "thirdparty.apk")
        val axml = buildSyntheticAxml(sampleThirdPartyPkg, "1.4.31", 1431, "androidx.core.app.CoreComponentFactory")
        AlignedApkZipWriter(mockApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", ByteArray(32), storeUncompressed = true)
            w.writeEntry("lib/arm64-v8a/libengine.so", buildSyntheticElf64Arm64(0x4000L), storeUncompressed = true)
            w.writeEntry("lib/arm64-v8a/libpairipcore.so", buildSyntheticElf64Arm64(0x4000L), storeUncompressed = true)
            w.writeEntry("assets/config.json", """{"demo":true}""".toByteArray(), storeUncompressed = true)
        }
        val splitSet = SplitApkManager.resolveFromFiles(listOf(mockApk))
        val inspection = ApkInspector.inspectSplitSet(splitSet)

        // 1. Static scanner MUST emit ONLY STATIC_HEURISTIC indications — zero VERIFIED_BARRIER from filenames/package!
        val signals = IntegritySignalScanner.scan(inspection)
        assertTrue(signals.all { it.confidence == SignalConfidence.INDICATION && it.stage == EvidenceStage.STATIC_HEURISTIC })
        assertTrue(signals.any { it.code == "PROTECTION_WRAPPER_LIB_HINT" && it.evidence == "libpairipcore.so" })

        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = inspection.manifest.packageName,
            targetVersionCode = inspection.manifest.versionCode,
            targetAbis = inspection.allAbis,
            descriptor = null,
            detectedSignals = signals,
            runtimeTested = false
        )
        assertEquals(TargetStatus.UNSUPPORTED, eval.status)
        assertEquals(PolicyDecision.DENY_UNREGISTERED, eval.policy.decision)
        assertEquals(AuthorizationStatus.UNREGISTERED, eval.authorization.status)
        assertTrue(eval.verifiedBarriers.isEmpty())
        assertTrue(!eval.runtimeTested)

        // 2. Packager rejects unregistered third-party app with TargetAuthorizationException (UNSUPPORTED / DENY_UNREGISTERED)
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = splitSet,
                bridgeRuntimeDexBytes = ByteArray(16),
                modules = emptyList(),
                outputDir = File(workDir, "out"),
                signingManager = SigningManager(File(workDir, "ks.p12"))
            )
            fail("Expected TargetAuthorizationException for unregistered $sampleThirdPartyPkg")
        } catch (expected: TargetAuthorizationException) {
            assertEquals(TargetStatus.UNSUPPORTED, expected.status)
            assertEquals(PolicyDecision.DENY_UNREGISTERED, expected.policyDecision)
        }

        // 3. Even when registered as UNVERIFIED_THIRD_PARTY, authorization blocks it independently (AUTHORIZATION_REQUIRED)
        val regDir = tempFolder.newFolder("reg_unauth")
        val reg = TargetRegistryStore(regDir, includeBuiltins = true)
        reg.registerDescriptor(
            TargetDescriptor(
                packageName = sampleThirdPartyPkg,
                displayName = "Sample Third-Party Game",
                hostContract = HostContractType.JVM_APP_COMPONENT_FACTORY,
                authorizationBasis = AuthorizationBasis.UNVERIFIED_THIRD_PARTY
            )
        )
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = splitSet,
                bridgeRuntimeDexBytes = ByteArray(16),
                modules = emptyList(),
                outputDir = File(workDir, "out_unauth"),
                signingManager = SigningManager(File(workDir, "ks.p12")),
                targetRegistry = reg
            )
            fail("Expected TargetAuthorizationException for UNVERIFIED_THIRD_PARTY")
        } catch (expected: TargetAuthorizationException) {
            assertEquals(TargetStatus.AUTHORIZATION_REQUIRED, expected.status)
            assertEquals(PolicyDecision.DENY_AUTHORIZATION, expected.policyDecision)
        }
    }

    @Test
    fun noarchAbiAllowedOnlyForPureDexModulesWithoutNativeDependenciesAndProhibitedScopeThrowsPolicyException() {
        val workDir = tempFolder.newFolder("noarch_and_policy")
        val baseApk = File(workDir, "base.apk")
        val axml = buildSyntheticAxml("com.asaforge.sandbox.basic", "1.0.0", 1, "com.asaforge.sandbox.basic.SandboxBasicComponentFactory")
        AlignedApkZipWriter(baseApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
        }
        val splitSet = SplitApkManager.resolveFromFiles(listOf(baseApk))
        val signer = SigningManager(File(workDir, "ks.p12"))

        // 1. Pure-DEX module declaring supportedAbis = ["noarch"] MUST succeed
        val pureDexNoarch = AsaModulePayload(
            moduleId = "com.asaforge.mod.pure_dex_noarch",
            name = "Pure DEX Noarch",
            version = "1.0.0",
            versionCode = 1,
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            supportedAbis = listOf("noarch"),
            entryClassName = "com.example.PureDex",
            dexBytes = "dex\n035\u0000MOD".toByteArray()
        )
        val okOut = MultiModulePackager.patchAndSignMultiModule(
            cleanBaselineSplitSet = splitSet,
            bridgeRuntimeDexBytes = "dex\n035\u0000BR".toByteArray(),
            modules = listOf(pureDexNoarch),
            outputDir = File(workDir, "out_pure"),
            signingManager = signer,
            enforcePublisherTrust = false
        )
        assertTrue(okOut.verifiedByApkVerifier)

        // 2. Module with native .so claiming "noarch" MUST be rejected!
        val nativeClaimingNoarch = pureDexNoarch.copy(
            moduleId = "com.asaforge.mod.native_noarch",
            nativeLibsArm64 = mapOf("libfake.so" to buildSyntheticElf64Arm64(0x4000L))
        )
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(nativeClaimingNoarch),
                File(workDir, "out_nat_noarch"), signer, enforcePublisherTrust = false
            )
            fail("Expected PackagingCompatibilityException when native module declares noarch")
        } catch (expected: PackagingCompatibilityException) {
            assertTrue(expected.message!!.contains("arm64-v8a"))
        }

        // 3. Module with LUA_54 native capability claiming "noarch" MUST be rejected!
        val luaClaimingNoarch = pureDexNoarch.copy(
            moduleId = "com.asaforge.mod.lua_noarch",
            requestedCapabilities = listOf("LUA_54")
        )
        val luaSplitSet = SplitApkManager.resolveFromFiles(listOf(File(workDir, "lua_base.apk").also { f ->
            AlignedApkZipWriter(f.outputStream().buffered()).use { w ->
                w.writeEntry("AndroidManifest.xml", buildSyntheticAxml("com.asaforge.sandbox.lua", "1.0.0", 1, "com.asaforge.sandbox.lua.LuaFactory"), storeUncompressed = false)
                w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
            }
        }))
        try {
            MultiModulePackager.patchAndSignMultiModule(
                luaSplitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(luaClaimingNoarch.copy(targetPackage = "com.asaforge.sandbox.lua")),
                File(workDir, "out_lua_noarch"), signer, enforcePublisherTrust = false
            )
            fail("Expected PackagingCompatibilityException when LUA_54 module declares noarch")
        } catch (expected: PackagingCompatibilityException) {
            assertTrue(expected.message!!.contains("arm64-v8a"))
        }

        // 4. Prohibited scope MUST throw ScopePolicyViolationException (POLICY_DENIED, not TargetAuthorizationException!)
        val prohibitedMod = pureDexNoarch.copy(
            moduleId = "com.asaforge.mod.bad_scope",
            modificationScopes = listOf("MONETIZATION_BILLING")
        )
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(prohibitedMod),
                File(workDir, "out_prohibited"), signer, enforcePublisherTrust = false
            )
            fail("Expected ScopePolicyViolationException for prohibited scope")
        } catch (expected: ScopePolicyViolationException) {
            assertTrue(expected.message!!.contains("POLICY_DENIED"))
        }
    }

    @Test
    fun rejectsHostNativeLibraryCollisionInBaseAndSplitApks() {
        val workDir = tempFolder.newFolder("collision_test")
        val baseApk = File(workDir, "base.apk")
        val splitApk = File(workDir, "split_config.arm64_v8a.apk")
        val baseAxml = buildSyntheticAxml("com.asaforge.sandbox.split", "1.0.0", 1, "com.asaforge.sandbox.split.SandboxSplitComponentFactory")
        val splitAxml = buildSyntheticSplitAxml("com.asaforge.sandbox.split", "config.arm64_v8a")

        AlignedApkZipWriter(baseApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", baseAxml, storeUncompressed = false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
            w.writeEntry("lib/arm64-v8a/libhost_base.so", buildSyntheticElf64Arm64(0x4000L), storeUncompressed = true)
        }
        AlignedApkZipWriter(splitApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", splitAxml, storeUncompressed = false)
            w.writeEntry("lib/arm64-v8a/libsandbox_split.so", buildSyntheticElf64Arm64(0x4000L), storeUncompressed = true)
        }

        val splitSet = SplitApkManager.resolveFromFiles(listOf(baseApk, splitApk))
        val signer = SigningManager(File(workDir, "ks.p12"))

        // 1. Collision with base APK native lib MUST throw HostNativeLibraryCollisionException
        val baseCollider = AsaModulePayload(
            moduleId = "com.asaforge.mod.collide_base",
            name = "Base Collider",
            version = "1.0.0",
            versionCode = 1,
            targetPackage = "com.asaforge.sandbox.split",
            compatibleVersionCodes = listOf(1L),
            entryClassName = "com.example.Mod",
            dexBytes = "dex\n035\u0000MOD".toByteArray(),
            nativeLibsArm64 = mapOf("libhost_base.so" to buildSyntheticElf64Arm64(0x4000L))
        )
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = splitSet,
                bridgeRuntimeDexBytes = "dex\n035\u0000BRIDGE".toByteArray(),
                modules = listOf(baseCollider),
                outputDir = File(workDir, "out_base_col"),
                signingManager = signer,
                enforcePublisherTrust = false
            )
            fail("Expected HostNativeLibraryCollisionException for base APK collision")
        } catch (expected: HostNativeLibraryCollisionException) {
            assertTrue(expected.message!!.contains("libhost_base.so"))
        }

        // 2. Collision with SPLIT APK native lib MUST ALSO throw HostNativeLibraryCollisionException!
        val splitCollider = baseCollider.copy(
            moduleId = "com.asaforge.mod.collide_split",
            nativeLibsArm64 = mapOf("libsandbox_split.so" to buildSyntheticElf64Arm64(0x4000L))
        )
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = splitSet,
                bridgeRuntimeDexBytes = "dex\n035\u0000BRIDGE".toByteArray(),
                modules = listOf(splitCollider),
                outputDir = File(workDir, "out_split_col"),
                signingManager = signer,
                enforcePublisherTrust = false
            )
            fail("Expected HostNativeLibraryCollisionException for split APK collision")
        } catch (expected: HostNativeLibraryCollisionException) {
            assertTrue(expected.message!!.contains("libsandbox_split.so"))
            assertTrue(expected.message!!.contains("split_config.arm64_v8a.apk"))
        }
    }

    @Test
    fun rejectsIncompatiblePackageVersionCodeAbiAndUntrustedPublisher() {
        val workDir = tempFolder.newFolder("compat_test")
        val baseApk = File(workDir, "base.apk")
        val axml = buildSyntheticAxml("com.asaforge.sandbox.basic", "1.0.0", 1, "com.asaforge.sandbox.basic.SandboxBasicComponentFactory")
        AlignedApkZipWriter(baseApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
        }
        val splitSet = SplitApkManager.resolveFromFiles(listOf(baseApk))
        val signer = SigningManager(File(workDir, "ks.p12"))
        val validMod = AsaModulePayload(
            moduleId = "com.asaforge.mod.check",
            name = "Compat Check",
            version = "1.0.0",
            versionCode = 1,
            targetPackage = "com.asaforge.sandbox.basic",
            compatibleVersionCodes = listOf(1L),
            supportedAbis = listOf("arm64-v8a"),
            entryClassName = "com.example.Mod",
            dexBytes = "dex\n035\u0000MOD".toByteArray()
        )

        // Wrong target package
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(validMod.copy(targetPackage = "com.asaforge.sandbox.split")),
                File(workDir, "o1"), signer, enforcePublisherTrust = false
            )
            fail("Expected PackagingCompatibilityException for wrong targetPackage")
        } catch (expected: PackagingCompatibilityException) {
            assertTrue(expected.message!!.contains("cannot package into"))
        }

        // Incompatible versionCode
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(validMod.copy(compatibleVersionCodes = listOf(99L))),
                File(workDir, "o2"), signer, enforcePublisherTrust = false
            )
            fail("Expected PackagingCompatibilityException for incompatible versionCode")
        } catch (expected: PackagingCompatibilityException) {
            assertTrue(expected.message!!.contains("versionCode=1"))
        }

        // Incompatible ABI
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(validMod.copy(supportedAbis = listOf("armeabi-v7a"))),
                File(workDir, "o3"), signer, enforcePublisherTrust = false
            )
            fail("Expected PackagingCompatibilityException for missing arm64-v8a")
        } catch (expected: PackagingCompatibilityException) {
            assertTrue(expected.message!!.contains("arm64-v8a"))
        }

        // Untrusted publisher when enforcePublisherTrust = true
        try {
            MultiModulePackager.patchAndSignMultiModule(
                splitSet, "dex\n035\u0000BR".toByteArray(),
                listOf(validMod.copy(publisherKeySha256 = "00:11", publisherTrustLevel = "UNTRUSTED_UNPINNED")),
                File(workDir, "o4"), signer, enforcePublisherTrust = true
            )
            fail("Expected SecurityException for untrusted publisher")
        } catch (expected: SecurityException) {
            assertTrue(expected.message!!.contains("Publisher trust verification failed"))
        }
    }

    private fun buildSyntheticSplitAxml(packageName: String, splitName: String): ByteArray {
        val strings = listOf("manifest", "package", packageName, "split", splitName)
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = strData.size()
            val s = strings[i]
            val b = s.toByteArray(StandardCharsets.UTF_16LE)
            strData.write(s.length and 0xFF); strData.write((s.length shr 8) and 0xFF)
            strData.write(b); strData.write(0); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strBytes = strData.toByteArray()
        val spSize = 28 + strings.size * 4 + strBytes.size
        val spBuf = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(1); spBuf.putShort(28); spBuf.putInt(spSize)
        spBuf.putInt(strings.size); spBuf.putInt(0); spBuf.putInt(0)
        spBuf.putInt(28 + strings.size * 4); spBuf.putInt(0)
        offsets.forEach { spBuf.putInt(it) }; spBuf.put(strBytes)

        val attrs = listOf(intArrayOf(-1, 1, 2, 3, 2), intArrayOf(-1, 3, 4, 3, 4))
        val sz = 36 + attrs.size * 20
        val eBuf = ByteBuffer.allocate(sz).order(ByteOrder.LITTLE_ENDIAN)
        eBuf.putShort(0x0102); eBuf.putShort(16); eBuf.putInt(sz); eBuf.putInt(1); eBuf.putInt(-1)
        eBuf.putInt(-1); eBuf.putInt(0); eBuf.putShort(20); eBuf.putShort(20); eBuf.putShort(attrs.size.toShort())
        eBuf.putShort(0); eBuf.putShort(0); eBuf.putShort(0)
        attrs.forEach { a ->
            eBuf.putInt(a[0]); eBuf.putInt(a[1]); eBuf.putInt(a[2])
            eBuf.putShort(8); eBuf.put(0); eBuf.put(a[3].toByte()); eBuf.putInt(a[4])
        }

        val total = 8 + spSize + sz
        val out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(3); out.putShort(8); out.putInt(total)
        out.put(spBuf.array()); out.put(eBuf.array())
        return out.array()
    }

    private fun buildSyntheticElf64Arm64(loadAlign: Long): ByteArray {
        val bytes = ByteArray(128)
        val b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        bytes[0] = 0x7F; bytes[1] = 'E'.code.toByte(); bytes[2] = 'L'.code.toByte(); bytes[3] = 'F'.code.toByte()
        bytes[4] = 2
        b.putShort(18, 183)
        b.putLong(32, 64L)
        b.putShort(54, 56)
        b.putShort(56, 1)
        b.putInt(64, 1)
        b.putLong(64 + 48, loadAlign)
        return bytes
    }

    private fun buildSyntheticAxml(
        packageName: String,
        versionName: String,
        versionCode: Int,
        factoryName: String
    ): ByteArray {
        val strings = listOf(
            "versionCode", "versionName", "appComponentFactory",
            "http://schemas.android.com/apk/res/android",
            "manifest", "package", packageName, versionName, "application", factoryName
        )
        val resIds = intArrayOf(
            AxmlManifestParser.ATTR_VERSION_CODE,
            AxmlManifestParser.ATTR_VERSION_NAME,
            AxmlManifestParser.ATTR_APP_COMPONENT_FACTORY
        )
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = strData.size()
            val s = strings[i]
            val b = s.toByteArray(StandardCharsets.UTF_16LE)
            strData.write(s.length and 0xFF); strData.write((s.length shr 8) and 0xFF)
            strData.write(b); strData.write(0); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strBytes = strData.toByteArray()
        val spSize = 28 + strings.size * 4 + strBytes.size
        val spBuf = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(1); spBuf.putShort(28); spBuf.putInt(spSize)
        spBuf.putInt(strings.size); spBuf.putInt(0); spBuf.putInt(0)
        spBuf.putInt(28 + strings.size * 4); spBuf.putInt(0)
        offsets.forEach { spBuf.putInt(it) }; spBuf.put(strBytes)

        val rmSize = 8 + resIds.size * 4
        val rmBuf = ByteBuffer.allocate(rmSize).order(ByteOrder.LITTLE_ENDIAN)
        rmBuf.putShort(0x0180); rmBuf.putShort(8); rmBuf.putInt(rmSize)
        resIds.forEach { rmBuf.putInt(it) }

        fun elem(nameIdx: Int, attrs: List<IntArray>): ByteArray {
            val sz = 36 + attrs.size * 20
            val b = ByteBuffer.allocate(sz).order(ByteOrder.LITTLE_ENDIAN)
            b.putShort(0x0102); b.putShort(16); b.putInt(sz); b.putInt(1); b.putInt(-1)
            b.putInt(-1); b.putInt(nameIdx); b.putShort(20); b.putShort(20); b.putShort(attrs.size.toShort())
            b.putShort(0); b.putShort(0); b.putShort(0)
            attrs.forEach { a ->
                b.putInt(a[0]); b.putInt(a[1]); b.putInt(a[2])
                b.putShort(8); b.put(0); b.put(a[3].toByte()); b.putInt(a[4])
            }
            return b.array()
        }

        val eManifest = elem(4, listOf(
            intArrayOf(-1, 5, 6, 3, 6),
            intArrayOf(3, 0, -1, 0x10, versionCode),
            intArrayOf(3, 1, 7, 3, 7)
        ))
        val eApp = elem(8, listOf(intArrayOf(3, 2, 9, 3, 9)))

        val total = 8 + spSize + rmSize + eManifest.size + eApp.size
        val out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(3); out.putShort(8); out.putInt(total)
        out.put(spBuf.array()); out.put(rmBuf.array()); out.put(eManifest); out.put(eApp)
        return out.array()
    }

    @Test
    fun removesDeclaredSafeAssetAndRawEntriesAcrossBaseAndSplitApksAndRecordsInPatchManifest() {
        val workDir = tempFolder.newFolder("remove_entries_test")
        val baseApk = File(workDir, "base.apk")
        val splitApk = File(workDir, "split_config.arm64_v8a.apk")

        val baseAxml = buildSyntheticAxml(
            "com.asaforge.sandbox.split",
            "1.0.0",
            1,
            "com.asaforge.sandbox.split.SandboxSplitComponentFactory"
        )
        AlignedApkZipWriter(baseApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", baseAxml, storeUncompressed = false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), storeUncompressed = true)
            w.writeEntry("assets/obsolete_banner.txt", "remove-me".toByteArray(), storeUncompressed = false)
            w.writeEntry("assets/keep_me.txt", "keep-me".toByteArray(), storeUncompressed = false)
        }
        val splitAxml = buildSyntheticSplitAxml("com.asaforge.sandbox.split", "config.arm64_v8a")
        AlignedApkZipWriter(splitApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", splitAxml, storeUncompressed = false)
            w.writeEntry("lib/arm64-v8a/libsandbox_split.so", buildSyntheticElf64Arm64(0x4000L), storeUncompressed = true)
            w.writeEntry("res/raw/unused_clip.bin", byteArrayOf(1, 2, 3, 4), storeUncompressed = true)
        }

        val splitSet = SplitApkManager.resolveFromFiles(listOf(baseApk, splitApk))
        val signer = SigningManager(File(workDir, "ks.p12"))

        val cleanerMod = AsaModulePayload(
            moduleId = "com.asaforge.mod.cleaner",
            name = "Asset Cleaner",
            version = "1.0.0",
            versionCode = 100,
            targetPackage = "com.asaforge.sandbox.split",
            compatibleVersionCodes = listOf(1L),
            supportedAbis = listOf("arm64-v8a"),
            entryClassName = "com.example.CleanerMod",
            dexBytes = "dex\n035\u0000MOD".toByteArray(),
            removeEntries = listOf("assets/obsolete_banner.txt", "res/raw/unused_clip.bin")
        )

        val result = MultiModulePackager.patchAndSignMultiModule(
            cleanBaselineSplitSet = splitSet,
            bridgeRuntimeDexBytes = "dex\n035\u0000BRIDGE".toByteArray(),
            modules = listOf(cleanerMod),
            outputDir = File(workDir, "out_clean"),
            signingManager = signer,
            enforcePublisherTrust = false
        )

        assertTrue(result.verifiedByApkVerifier)
        assertTrue(result.removedEntries.contains("assets/obsolete_banner.txt"))
        assertTrue(result.removedEntries.contains("split_config.arm64_v8a.apk:res/raw/unused_clip.bin"))

        java.util.zip.ZipFile(result.signedSplitSet.baseApk).use { z ->
            assertNull("Removed base asset must be absent", z.getEntry("assets/obsolete_banner.txt"))
            assertNotNull("Non-removed base asset must be preserved", z.getEntry("assets/keep_me.txt"))
        }
        java.util.zip.ZipFile(result.signedSplitSet.splitApks.single()).use { z ->
            assertNull("Removed split raw entry must be absent", z.getEntry("res/raw/unused_clip.bin"))
            assertNotNull("Host split native lib must remain untouched", z.getEntry("lib/arm64-v8a/libsandbox_split.so"))
        }

        val pm = ApkInspector.readPatchManifest(result.signedSplitSet.baseApk)
        assertNotNull(pm)
        assertEquals(2, pm!!.removedEntries.size)
        assertTrue(ApkInspector.verifyPatchedPayloadHashes(result.signedSplitSet.baseApk).allMatched)

        // Defense-in-depth: PrePackagingValidator MUST block unsafe removeEntries even if constructed directly
        val badMod = cleanerMod.copy(removeEntries = listOf("assets/../lib/arm64-v8a/libsandbox_split.so"))
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = splitSet,
                bridgeRuntimeDexBytes = "dex\n035\u0000BRIDGE".toByteArray(),
                modules = listOf(badMod),
                outputDir = File(workDir, "out_bad"),
                signingManager = signer,
                enforcePublisherTrust = false
            )
            fail("Expected AfmodFormatException when attempting unsafe removeEntries path traversal")
        } catch (expected: com.asaforge.module.format.AfmodFormatException) {
            assertTrue(expected.message!!.contains("Invalid or unsafe path in removeEntries"))
        }
    }
}
