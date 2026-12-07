/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.android.apksig.ApkVerifier
import com.asaforge.core.model.ApkEntrySummary
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.ManifestSummary
import com.asaforge.core.model.NativeLibInfo
import com.asaforge.core.model.SigningInfoSummary
import com.asaforge.core.model.SplitSet
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

/**
 * Strictly read-only, 100% generic APK & Split APK Inspector.
 * Contains ZERO hardcoded third-party app or game references.
 */
object ApkInspector {
    const val RUNTIME_CONFIG_ASSET = "assets/asaforge/runtime-config.json"
    const val LEGACY_MODULE_MANIFEST_ASSET = "assets/patcher/module-manifest.json"

    private val CONFIG_AND_SCRIPT_EXTENSIONS = setOf(
        "json", "xml", "lua", "txt", "cfg", "ini", "yaml", "yml", "properties", "csv", "js", "toml", "sql", "db"
    )

    fun inspectSingle(apkFile: File): ApkInspectionReport =
        inspectSplitSet(SplitSet(baseApk = apkFile, splitApks = emptyList()))

    fun inspectSplitSet(splitSet: SplitSet): ApkInspectionReport {
        val baseManifest = parseManifestFromApk(splitSet.baseApk)
        val dexResults = mutableListOf<DexQuickInspector.DexParseResult>()
        val assetExtCounts = HashMap<String, Int>()
        val notableConfigAssets = mutableListOf<String>()

        val summaries = splitSet.allApks.map { file ->
            inspectApkFile(
                file = file,
                isBase = (file == splitSet.baseApk),
                appPackageName = baseManifest.packageName,
                dexResults = dexResults,
                assetExtCounts = assetExtCounts,
                notableConfigAssets = notableConfigAssets
            )
        }
        val signing = verifySigning(splitSet.baseApk)
        val allAbis = summaries.flatMap { it.abis }.toSet()
        val totalSize = summaries.sumOf { it.sizeBytes }
        val hasRuntimeConfig = summaries.any { it.hasAsaRuntimeConfig }
        val deployedVersions = readDeployedModuleVersions(splitSet.baseApk)
        val deployedIds = deployedVersions.keys.toList()
        val topPackages = DexQuickInspector.mergeTopPackages(dexResults.map { it.packageCounts }, limit = 15)
        val engines = detectGenericEngines(summaries, topPackages.map { it.packagePrefix })
        val moddingSurface = DexQuickInspector.buildModdingSurface(
            appPackageName = baseManifest.packageName,
            dexResults = dexResults,
            assetExtensionCounts = assetExtCounts,
            notableConfigAssets = notableConfigAssets
        )
        val allDexPackages = dexResults.flatMap { it.packageCounts.keys }.distinct()
        val allAppClasses = dexResults.flatMap { it.appClasses }
        val allSampleAssets = summaries.flatMap { it.sampleAssetPaths }.distinct()
        val moddingPotential = ModdingPotentialAnalyzer.analyze(
            manifest = baseManifest,
            splits = summaries,
            detectedEngines = engines,
            allDexPackages = allDexPackages,
            allAppClasses = allAppClasses,
            moddingSurface = moddingSurface,
            notableConfigAssets = notableConfigAssets,
            sampleAssets = allSampleAssets
        )

        return ApkInspectionReport(
            manifest = baseManifest,
            splits = summaries,
            signing = signing,
            allAbis = allAbis,
            totalSizeBytes = totalSize,
            hasAsaRuntimeConfig = hasRuntimeConfig,
            deployedModuleIds = deployedIds,
            deployedModuleVersions = deployedVersions,
            detectedEngines = engines,
            dexSummaries = dexResults.map { it.summary },
            topDexPackages = topPackages,
            moddingSurface = moddingSurface,
            moddingPotential = moddingPotential
        )
    }

    fun parseManifestFromApk(apkFile: File): ManifestSummary {
        ZipFile(apkFile).use { zip ->
            val entry = zip.getEntry("AndroidManifest.xml")
                ?: error("AndroidManifest.xml missing in ${apkFile.name}")
            val bytes = zip.getInputStream(entry).use { it.readBytes() }
            return AxmlManifestParser.parse(bytes)
        }
    }

    private fun readDeployedModuleVersions(baseApk: File): Map<String, Int> {
        return runCatching {
            ZipFile(baseApk).use { zip ->
                val entry = zip.getEntry(RUNTIME_CONFIG_ASSET) ?: return@use emptyMap()
                val raw = zip.getInputStream(entry).use { it.readBytes() }
                val root = StrictJsonParser.parseObject(raw)
                @Suppress("UNCHECKED_CAST")
                val modules = root["modules"] as? List<Map<String, Any?>> ?: emptyList()
                val map = linkedMapOf<String, Int>()
                for (m in modules) {
                    val id = m["moduleId"] as? String ?: continue
                    val vc = (m["versionCode"] as? Number)?.toInt() ?: 0
                    map[id] = vc
                }
                map
            }
        }.getOrDefault(emptyMap())
    }

    private fun inspectApkFile(
        file: File,
        isBase: Boolean,
        appPackageName: String,
        dexResults: MutableList<DexQuickInspector.DexParseResult>,
        assetExtCounts: MutableMap<String, Int>,
        notableConfigAssets: MutableList<String>
    ): ApkEntrySummary {
        val dexEntries = mutableListOf<String>()
        val nativeLibs = mutableListOf<String>()
        val nativeLibInfos = mutableListOf<NativeLibInfo>()
        val abis = mutableSetOf<String>()
        val sampleAssets = mutableListOf<String>()
        var totalEntries = 0
        var assetEntryCount = 0
        var hasRuntimeConfig = false
        var splitName: String? = null

        ZipFile(file).use { zip ->
            val manifestEntry = zip.getEntry("AndroidManifest.xml")
            if (manifestEntry != null) {
                val manifestBytes = zip.getInputStream(manifestEntry).use { it.readBytes() }
                splitName = runCatching { AxmlManifestParser.parse(manifestBytes).splitName }.getOrNull()
            }
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val name = entry.name
                totalEntries++
                when {
                    name.matches(Regex("^classes\\d*\\.dex$")) -> {
                        dexEntries += name
                        if (entry.size in 112L..25_000_000L || entry.size < 0L) {
                            runCatching {
                                val dexBytes = zip.getInputStream(entry).use { it.readBytes() }
                                if (dexBytes.size <= 25_000_000) {
                                    DexQuickInspector.inspectDex(file.name, name, dexBytes, appPackageName)?.let { parsed ->
                                        dexResults += parsed
                                    }
                                }
                            }
                        }
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        nativeLibs += name
                        val parts = name.split('/')
                        val abi = if (parts.size >= 3) parts[1] else "unknown"
                        if (parts.size >= 3) abis += abi
                        val elfResult = runCatching {
                            zip.getInputStream(entry).use { DexQuickInspector.inspectElfNativeLibrary(it) }
                        }.getOrDefault(DexQuickInspector.ElfInspectionResult(false, null, emptyList()))
                        nativeLibInfos += NativeLibInfo(
                            path = name,
                            abi = abi,
                            sizeBytes = entry.size.coerceAtLeast(0L),
                            compressed = entry.method != ZipEntry.STORED,
                            elf64 = elfResult.elf64,
                            elfLoad16KbAligned = elfResult.aligned16Kb,
                            signatureCheckHints = elfResult.signatureCheckHints
                        )
                    }
                    name.startsWith("assets/") && !entry.isDirectory -> {
                        assetEntryCount++
                        if (sampleAssets.size < 15) sampleAssets += name
                        val fileNamePart = name.substringAfterLast('/')
                        val ext = fileNamePart.substringAfterLast('.', "").lowercase(Locale.US)
                        val extKey = if (ext.isBlank() || ext == fileNamePart.lowercase(Locale.US)) "(no-ext)" else ".$ext"
                        assetExtCounts[extKey] = (assetExtCounts[extKey] ?: 0) + 1
                        if (ext in CONFIG_AND_SCRIPT_EXTENSIONS && notableConfigAssets.size < 40) {
                            notableConfigAssets += name
                        }
                        if (name == RUNTIME_CONFIG_ASSET || name == LEGACY_MODULE_MANIFEST_ASSET) {
                            hasRuntimeConfig = true
                        }
                    }
                }
            }
        }

        return ApkEntrySummary(
            file = file,
            fileName = file.name,
            sizeBytes = file.length(),
            sha256 = sha256Hex(file),
            isBase = isBase,
            splitName = splitName,
            dexEntries = dexEntries.sorted(),
            nativeLibs = nativeLibs.sorted(),
            abis = abis,
            hasAsaRuntimeConfig = hasRuntimeConfig,
            totalEntryCount = totalEntries,
            assetEntryCount = assetEntryCount,
            sampleAssetPaths = sampleAssets,
            nativeLibInfos = nativeLibInfos.sortedBy { it.path }
        )
    }

    private fun detectGenericEngines(
        splits: List<ApkEntrySummary>,
        topPackages: List<String>
    ): List<String> {
        val libs = splits.flatMap { it.nativeLibs }.map { it.substringAfterLast('/') }.toSet()
        val out = linkedSetOf<String>()
        if ("libil2cpp.so" in libs) out += "Unity (IL2CPP)"
        else if ("libunity.so" in libs || "libmono.so" in libs) out += "Unity"
        if ("libgdx.so" in libs || topPackages.any { it.startsWith("com.badlogic.gdx") }) out += "libGDX"
        if ("libflutter.so" in libs) out += "Flutter"
        if ("libreactnativejni.so" in libs || "libhermes.so" in libs) out += "React Native"
        if ("libUE4.so" in libs || "libUnreal.so" in libs) out += "Unreal Engine"
        if ("libgodot_android.so" in libs) out += "Godot"
        if (libs.any { it.startsWith("libcocos2d") }) out += "Cocos2d-x"
        if (out.isEmpty()) {
            out += if (libs.isEmpty()) "Android JVM / DEX (Pure)" else "Android JVM + Native C/C++"
        }
        return out.toList()
    }

    fun verifySigning(apkFile: File): SigningInfoSummary {
        return try {
            val result = ApkVerifier.Builder(apkFile)
                .setMinCheckedPlatformVersion(28)
                .build()
                .verify()
            val cert = result.signerCertificates.firstOrNull()
            val sha256Colon = cert?.encoded?.let { Sha256Util.colonHex(Sha256Util.digestBytes(it)) }
            SigningInfoSummary(
                verified = result.isVerified,
                v1Scheme = result.isVerifiedUsingV1Scheme,
                v2Scheme = result.isVerifiedUsingV2Scheme,
                v3Scheme = result.isVerifiedUsingV3Scheme,
                signerSubjectDn = cert?.subjectX500Principal?.name,
                signerCertSha256 = sha256Colon,
                errors = result.allErrors.map { it.toString() }
            )
        } catch (e: Exception) {
            SigningInfoSummary(
                verified = false,
                v1Scheme = false,
                v2Scheme = false,
                v3Scheme = false,
                signerSubjectDn = null,
                signerCertSha256 = null,
                errors = listOf(e.message ?: e.javaClass.simpleName)
            )
        }
    }

    fun sha256Hex(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                digest.update(buf, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}
