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
import com.asaforge.core.model.DexFileSummary
import com.asaforge.core.model.DexPackageCount
import com.asaforge.core.model.ManifestSummary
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
    fun dexQuickInspectorParsesHeaderAndTopPackages() {
        val dexBytes = buildMinimalDex(
            version = "039",
            classDescriptors = listOf(
                "Lcom/example/game/Hero;",
                "Lcom/example/game/Dungeon;",
                "Lcom/badlogic/gdx/Game;"
            )
        )
        val parsed = DexQuickInspector.inspectDex("base.apk", "classes.dex", dexBytes)
        assertNotNull(parsed)
        assertEquals("039", parsed!!.summary.dexVersion)
        assertEquals(3, parsed.summary.classDefCount)
        assertEquals(2, parsed.packageCounts["com.example.game"])
        assertEquals(1, parsed.packageCounts["com.badlogic.gdx"])

        val merged = DexQuickInspector.mergeTopPackages(listOf(parsed.packageCounts))
        assertEquals("com.example.game", merged.first().packagePrefix)
        assertEquals(2, merged.first().classCount)
    }

    @Test
    fun exporterGeneratesMarkdownAndPlainTextReports() {
        val report = ApkInspectionReport(
            manifest = ManifestSummary(
                packageName = "com.example.dungeon",
                versionName = "4.0.3",
                versionCode = 932L,
                minSdk = 21,
                targetSdk = 35,
                appComponentFactory = "androidx.core.app.CoreComponentFactory",
                splitName = null,
                debuggable = false,
                applicationClassName = "com.example.dungeon.App",
                extractNativeLibs = false,
                permissions = listOf("android.permission.VIBRATE"),
                activities = listOf("com.example.dungeon.MainActivity"),
                services = emptyList(),
                receivers = emptyList(),
                providers = emptyList()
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
                    hasBpkAsset = false,
                    hasAsaRuntimeConfig = false,
                    totalEntryCount = 420,
                    assetEntryCount = 45,
                    sampleAssetPaths = listOf("assets/sprites/hero.png"),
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
            hasBpkAsset = false,
            hasLibGameSo = false,
            hasAsaRuntimeConfig = false,
            deployedModuleIds = emptyList(),
            detectedEngines = listOf("libGDX"),
            dexSummaries = listOf(
                DexFileSummary("base.apk", "classes.dex", 2_097_152L, "039", 820, 9100, 14200)
            ),
            topDexPackages = listOf(DexPackageCount("com.example.dungeon", 510))
        )

        val signals = IntegritySignalScanner.scan(report)
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = report.manifest.packageName,
            targetVersionCode = report.manifest.versionCode,
            targetAbis = report.allAbis,
            descriptor = null,
            detectedSignals = signals
        )

        assertEquals("com.example.dungeon_v4.0.3_inspect.md", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.MARKDOWN))
        assertEquals("com.example.dungeon_v4.0.3_inspect.txt", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.TEXT))

        val md = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.MARKDOWN,
            displayName = "Example Dungeon",
            report = report,
            evaluation = eval,
            matchedModuleSummaries = listOf("Toolkit v1.0.0 [Compatible]"),
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(md.contains("# Laporan Inspeksi APK: Example Dungeon"))
        assertTrue(md.contains("| Package Name | `com.example.dungeon` |"))
        assertTrue(md.contains("OK (16 KB)"))
        assertTrue(md.contains("`com.example.dungeon` — 510 class"))
        assertTrue(md.contains("android.permission.VIBRATE"))
        assertTrue(md.contains("libGDX"))

        val txt = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.TEXT,
            displayName = "Example Dungeon",
            report = report,
            evaluation = eval,
            matchedModuleSummaries = listOf("Toolkit v1.0.0 [Compatible]"),
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(txt.contains("LAPORAN INSPEKSI APK: Example Dungeon"))
        assertTrue(txt.contains("[5] NATIVE LIBRARIES & 16 KB ALIGNMENT (1)"))
        assertTrue(txt.contains("16KB=OK"))
        assertTrue(txt.contains("* com.example.dungeon (510 class)"))
        assertFalse(txt.contains("100% Offline"))
    }

    private fun buildMinimalElf64(ptLoadAlign: Long): ByteArray {
        val buf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte()) // ELFCLASS64
        buf.put(5, 1.toByte()) // ELFDATA2LSB
        buf.putLong(32, 64L)   // e_phoff = 64
        buf.putShort(54, 56)   // e_phentsize = 56
        buf.putShort(56, 1)    // e_phnum = 1
        // Program header at offset 64: p_type = PT_LOAD (1), p_align at +48
        buf.putInt(64, 1)
        buf.putLong(64 + 48, ptLoadAlign)
        return buf.array()
    }

    private fun buildMinimalDex(version: String, classDescriptors: List<String>): ByteArray {
        val headerSize = 112
        val n = classDescriptors.size
        val stringIdsOff = headerSize
        val typeIdsOff = stringIdsOff + n * 4
        val classDefsOff = typeIdsOff + n * 4
        val dataStart = classDefsOff + n * 32

        val encodedStrings = classDescriptors.map { s ->
            val utf8 = s.toByteArray(StandardCharsets.UTF_8)
            ByteArray(1 + utf8.size + 1).apply {
                this[0] = s.length.toByte() // ULEB128 (<128)
                System.arraycopy(utf8, 0, this, 1, utf8.size)
                this[1 + utf8.size] = 0
            }
        }
        val totalSize = dataStart + encodedStrings.sumOf { it.size }
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        // Magic: dex\n<ver>\0
        val magic = "dex\n$version\u0000".toByteArray(StandardCharsets.US_ASCII)
        buf.position(0)
        buf.put(magic)
        buf.putInt(56, n)            // string_ids_size
        buf.putInt(60, stringIdsOff) // string_ids_off
        buf.putInt(64, n)            // type_ids_size
        buf.putInt(68, typeIdsOff)   // type_ids_off
        buf.putInt(88, 42)           // method_ids_size
        buf.putInt(96, n)            // class_defs_size
        buf.putInt(100, classDefsOff) // class_defs_off

        var strCursor = dataStart
        for (i in 0 until n) {
            buf.putInt(stringIdsOff + i * 4, strCursor)
            buf.putInt(typeIdsOff + i * 4, i)
            buf.putInt(classDefsOff + i * 32, i)
            buf.position(strCursor)
            buf.put(encodedStrings[i])
            strCursor += encodedStrings[i].size
        }
        return buf.array()
    }
}
