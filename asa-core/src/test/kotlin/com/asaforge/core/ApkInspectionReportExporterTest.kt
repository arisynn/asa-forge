/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core

import com.asaforge.core.inspector.ApkInspectionReportExporter
import com.asaforge.core.inspector.DexQuickInspector
import com.asaforge.core.inspector.InspectionExportFormat
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.model.ApkEntrySummary
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.AppClassSurface
import com.asaforge.core.model.DexFileSummary
import com.asaforge.core.model.DexPackageCount
import com.asaforge.core.model.ManifestSummary
import com.asaforge.core.model.ModdingSurfaceSummary
import com.asaforge.core.model.NativeLibInfo
import com.asaforge.core.model.SigningInfoSummary
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

class ApkInspectionReportExporterTest {

    @Test
    fun elf16KbAlignmentDetectsAlignedAndUnalignedElf64() {
        val aligned = buildMinimalElf64(ptLoadAlign = 16384L)
        val unaligned = buildMinimalElf64(ptLoadAlign = 4096L)

        val (isElf64A, isAlignedA) = DexQuickInspector.inspectElf16KbAlignment(ByteArrayInputStream(aligned))
        assertTrue(isElf64A)
        assertEquals(true, isAlignedA)

        val (isElf64B, isAlignedB) = DexQuickInspector.inspectElf16KbAlignment(ByteArrayInputStream(unaligned))
        assertTrue(isElf64B)
        assertEquals(false, isAlignedB)
    }

    @Test
    fun dexQuickInspectorExtractsGenericModdingSurfaceClassesFieldsAndMethods() {
        val dexBytes = buildMinimalDexWithMembers(
            version = "039",
            classDescriptors = listOf(
                "Lcom/example/rpg/actors/Hero;",
                "Lcom/example/rpg/WorldState;",
                "Lcom/badlogic/gdx/Game;"
            ),
            fields = listOf(
                0 to "healthPoints",
                0 to "strength",
                1 to "goldCount"
            ),
            methods = listOf(
                0 to "healFull",
                0 to "earnExp",
                1 to "spawnItem",
                2 to "runOnRenderThread"
            )
        )
        val parsed = DexQuickInspector.inspectDex(
            splitFileName = "base.apk",
            entryName = "classes.dex",
            dexBytes = dexBytes,
            appPackageName = "com.example.rpg"
        )
        assertNotNull(parsed)
        assertEquals("039", parsed!!.summary.dexVersion)
        assertEquals(3, parsed.summary.classDefCount)
        assertEquals(2, parsed.appOwnedClassCount)
        assertEquals(2, parsed.readableClassCount)
        assertEquals(0, parsed.obfuscatedClassCount)

        val surface = DexQuickInspector.buildModdingSurface(
            appPackageName = "com.example.rpg",
            dexResults = listOf(parsed),
            assetExtensionCounts = mapOf(".json" to 4, ".png" to 12),
            notableConfigAssets = listOf("assets/balance/items.json")
        )
        assertTrue(surface.readabilityStatus.contains("Readable"))
        val heroCls = surface.notableClasses.firstOrNull { it.className == "com.example.rpg.actors.Hero" }
        assertNotNull(heroCls)
        assertTrue(heroCls!!.fieldNames.contains("healthPoints"))
        assertTrue(heroCls.fieldNames.contains("strength"))
        assertTrue(heroCls.methodNames.contains("healFull"))
        assertTrue(heroCls.methodNames.contains("earnExp"))
        assertTrue(surface.notableClasses.none { it.className.startsWith("com.badlogic.") })
    }

    @Test
    fun exporterGeneratesMarkdownAndPlainTextWithGenericModdingSurface() {
        val report = ApkInspectionReport(
            manifest = ManifestSummary(
                packageName = "com.example.rpg",
                versionName = "2.1.0",
                versionCode = 210L,
                minSdk = 24,
                targetSdk = 35,
                appComponentFactory = "androidx.core.app.CoreComponentFactory",
                splitName = null,
                debuggable = false,
                applicationClassName = "com.example.rpg.App",
                extractNativeLibs = false,
                permissions = listOf("android.permission.VIBRATE"),
                activities = listOf("com.example.rpg.MainActivity")
            ),
            splits = listOf(
                ApkEntrySummary(
                    file = File("base.apk"),
                    fileName = "base.apk",
                    sizeBytes = 10_485_760L,
                    sha256 = "a".repeat(64),
                    isBase = true,
                    splitName = null,
                    dexEntries = listOf("classes.dex"),
                    nativeLibs = listOf("lib/arm64-v8a/libgdx.so"),
                    abis = setOf("arm64-v8a"),
                    hasAsaRuntimeConfig = false,
                    totalEntryCount = 420,
                    assetEntryCount = 45,
                    sampleAssetPaths = listOf("assets/balance/items.json"),
                    nativeLibInfos = listOf(
                        NativeLibInfo(
                            path = "lib/arm64-v8a/libgdx.so",
                            abi = "arm64-v8a",
                            sizeBytes = 655_360L,
                            compressed = false,
                            elf64 = true,
                            elfLoad16KbAligned = true
                        )
                    )
                )
            ),
            signing = SigningInfoSummary(
                verified = true,
                v1Scheme = false,
                v2Scheme = true,
                v3Scheme = true,
                signerSubjectDn = "CN=Example Dev",
                signerCertSha256 = "AA:BB:CC:DD",
                errors = emptyList()
            ),
            allAbis = setOf("arm64-v8a"),
            totalSizeBytes = 10_485_760L,
            hasAsaRuntimeConfig = false,
            deployedModuleIds = emptyList(),
            detectedEngines = listOf("libGDX"),
            dexSummaries = listOf(
                DexFileSummary("base.apk", "classes.dex", 2_097_152L, "039", 820, 9100, 14200)
            ),
            topDexPackages = listOf(DexPackageCount("com.example.rpg", 510)),
            moddingSurface = ModdingSurfaceSummary(
                appNamespacePrefix = "com.example",
                appOwnedClassCount = 510,
                readableClassCount = 505,
                obfuscatedClassCount = 5,
                readabilityStatus = "Readable / Unobfuscated (99%)",
                subpackageCounts = listOf(DexPackageCount("actors", 42)),
                notableClasses = listOf(
                    AppClassSurface(
                        className = "com.example.rpg.actors.Hero",
                        subpackage = "actors",
                        fieldNames = listOf("healthPoints", "strength"),
                        methodNames = listOf("healFull", "earnExp")
                    )
                ),
                assetExtensionCounts = mapOf(".json" to 5),
                notableConfigAssets = listOf("assets/balance/items.json")
            )
        )

        val signals = IntegritySignalScanner.scan(report)
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = report.manifest.packageName,
            targetVersionCode = report.manifest.versionCode,
            targetAbis = report.allAbis,
            descriptor = null,
            detectedSignals = signals
        )

        assertEquals("com.example.rpg_v2.1.0_inspect.md", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.MARKDOWN))
        assertEquals("com.example.rpg_v2.1.0_inspect.txt", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.TEXT))

        val md = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.MARKDOWN,
            displayName = "Example RPG",
            report = report,
            evaluation = eval,
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(md.contains("## 3. Permukaan Mod & Struktur Class Aplikasi (Generic)"))
        assertTrue(md.contains("Readable / Unobfuscated (99%)"))
        assertTrue(md.contains("`com.example.rpg.actors.Hero`"))
        assertTrue(md.contains("`healthPoints`"))
        assertTrue(md.contains("`healFull`"))
        assertTrue(md.contains("assets/balance/items.json"))
        assertTrue(md.contains("OK (16 KB)"))

        val txt = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.TEXT,
            displayName = "Example RPG",
            report = report,
            evaluation = eval,
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(txt.contains("[3] PERMUKAAN MOD & STRUKTUR CLASS APLIKASI (GENERIC)"))
        assertTrue(txt.contains("com.example.rpg.actors.Hero [actors]"))
        assertTrue(txt.contains("16KB=OK"))
        assertFalse(txt.contains("100% Offline"))
    }

    private fun buildMinimalElf64(ptLoadAlign: Long): ByteArray {
        val buf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte())
        buf.put(5, 1.toByte())
        buf.putLong(32, 64L)
        buf.putShort(54, 56)
        buf.putShort(56, 1)
        buf.putInt(64, 1)
        buf.putLong(64 + 48, ptLoadAlign)
        return buf.array()
    }

    private fun buildMinimalDexWithMembers(
        version: String,
        classDescriptors: List<String>,
        fields: List<Pair<Int, String>>,
        methods: List<Pair<Int, String>>
    ): ByteArray {
        val allStrings = mutableListOf<String>()
        allStrings += classDescriptors
        val fieldNameStart = allStrings.size
        allStrings += fields.map { it.second }
        val methodNameStart = allStrings.size
        allStrings += methods.map { it.second }

        val headerSize = 112
        val stringIdsOff = headerSize
        val typeIdsOff = stringIdsOff + allStrings.size * 4
        val fieldIdsOff = typeIdsOff + classDescriptors.size * 4
        val methodIdsOff = fieldIdsOff + fields.size * 8
        val classDefsOff = methodIdsOff + methods.size * 8
        val dataStart = classDefsOff + classDescriptors.size * 32

        val encodedStrings = allStrings.map { s ->
            val utf8 = s.toByteArray(StandardCharsets.UTF_8)
            ByteArray(1 + utf8.size + 1).apply {
                this[0] = s.length.toByte()
                System.arraycopy(utf8, 0, this, 1, utf8.size)
                this[1 + utf8.size] = 0
            }
        }
        val totalSize = dataStart + encodedStrings.sumOf { it.size }
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        buf.position(0)
        buf.put("dex\n$version\u0000".toByteArray(StandardCharsets.US_ASCII))
        buf.putInt(56, allStrings.size)
        buf.putInt(60, stringIdsOff)
        buf.putInt(64, classDescriptors.size)
        buf.putInt(68, typeIdsOff)
        buf.putInt(80, fields.size)
        buf.putInt(84, fieldIdsOff)
        buf.putInt(88, methods.size)
        buf.putInt(92, methodIdsOff)
        buf.putInt(96, classDescriptors.size)
        buf.putInt(100, classDefsOff)

        var strCursor = dataStart
        for (i in allStrings.indices) {
            buf.putInt(stringIdsOff + i * 4, strCursor)
            buf.position(strCursor)
            buf.put(encodedStrings[i])
            strCursor += encodedStrings[i].size
        }
        for (i in classDescriptors.indices) {
            buf.putInt(typeIdsOff + i * 4, i)
            buf.putInt(classDefsOff + i * 32, i)
        }
        for ((i, f) in fields.withIndex()) {
            val off = fieldIdsOff + i * 8
            buf.putShort(off, f.first.toShort())
            buf.putShort(off + 2, 0)
            buf.putInt(off + 4, fieldNameStart + i)
        }
        for ((i, m) in methods.withIndex()) {
            val off = methodIdsOff + i * 8
            buf.putShort(off, m.first.toShort())
            buf.putShort(off + 2, 0)
            buf.putInt(off + 4, methodNameStart + i)
        }
        return buf.array()
    }
}
