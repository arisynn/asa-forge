package com.asaforge.core

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.AxmlManifestParser
import com.asaforge.core.packager.AlignedApkZipWriter
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.TargetAuthorizationException
import com.asaforge.module.model.AsaModulePayload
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
            signingManager = signer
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
            signingManager = signer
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
    fun blocksWildDarknessPatchEvenWithValidBridgeAndModules() {
        val workDir = tempFolder.newFolder("blocked_km2")
        val mockKm2 = File(workDir, "km2.apk")
        val axml = buildSyntheticAxml("com.ctugames.km2", "1.4.31", 1431, "androidx.core.app.CoreComponentFactory")
        AlignedApkZipWriter(mockKm2.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", ByteArray(32), storeUncompressed = true)
        }
        try {
            MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = SplitApkManager.resolveFromFiles(listOf(mockKm2)),
                bridgeRuntimeDexBytes = ByteArray(16),
                modules = emptyList(),
                outputDir = File(workDir, "out"),
                signingManager = SigningManager(File(workDir, "ks.p12"))
            )
            fail("Expected TargetAuthorizationException for com.ctugames.km2")
        } catch (expected: TargetAuthorizationException) {
            assertTrue(expected.message!!.contains("READ-ONLY"))
        }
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
}
