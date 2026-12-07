/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.split

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.SplitSet
import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.nio.charset.StandardCharsets

data class OfflineLibraryEntry(
    val packageName: String,
    val displayName: String,
    val versionName: String,
    val versionCode: Long,
    val signerCertSha256: String,
    val signerSubjectDn: String,
    val abis: List<String>,
    val splitCount: Int,
    val splitFileNames: List<String>,
    val totalSizeBytes: Long,
    val splitComplete: Boolean,
    val sourceFormat: String,
    val relativeDir: String,
    val importedAtMs: Long
)

data class OfflineLibraryImportResult(
    val entry: OfflineLibraryEntry,
    val inspection: ApkInspectionReport,
    val splitSet: SplitSet
)

/**
 * Persistent offline library for uninstalled external Android packages (.apk, .apks, .xapk,
 * and multi-file split APK selections imported via SAF).
 *
 * Allows full metadata, signer, ABI, split-completeness, and 4-axis AsaGuard compatibility
 * inspection WITHOUT requiring the APK to be installed on the device first.
 */
class OfflineLibraryStore(private val storeRoot: File) {
    private val indexFile = File(storeRoot, "offline_library_index.json")
    private val packagesDir = File(storeRoot, "packages")

    @Synchronized
    fun importBundleFile(bundleFile: File, displayNameHint: String? = null): OfflineLibraryImportResult {
        val staging = File(storeRoot, "_staging_${System.currentTimeMillis()}")
        try {
            val extracted = BundleArchiveExtractor.extractToSplitSet(bundleFile, staging)
            val ext = bundleFile.name.substringAfterLast('.', "apk").uppercase()
            val fmt = when (ext) {
                "APKS" -> "APKS"
                "XAPK" -> "XAPK"
                else -> if (extracted.allApks.size > 1) "MULTI_SPLIT" else "APK"
            }
            return persistSplitSet(extracted, fmt, displayNameHint)
        } finally {
            staging.deleteRecursively()
        }
    }

    @Synchronized
    fun importSplitFiles(splitFiles: List<File>, displayNameHint: String? = null): OfflineLibraryImportResult {
        require(splitFiles.isNotEmpty()) { "At least one APK file is required." }
        if (splitFiles.size == 1 && BundleArchiveExtractor.isBundleArchiveName(splitFiles.first().name)) {
            return importBundleFile(splitFiles.first(), displayNameHint)
        }
        val resolved = SplitApkManager.resolveFromFiles(splitFiles)
        val fmt = if (resolved.allApks.size > 1) "MULTI_SPLIT" else "APK"
        return persistSplitSet(resolved, fmt, displayNameHint)
    }

    private fun persistSplitSet(
        splitSet: SplitSet,
        sourceFormat: String,
        displayNameHint: String?
    ): OfflineLibraryImportResult {
        val inspection = ApkInspector.inspectSplitSet(splitSet)
        val pkg = inspection.manifest.packageName
        require(pkg.isNotBlank()) { "Imported APK declares no valid packageName." }

        val safeDir = pkg.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val pkgDir = File(packagesDir, safeDir)
        if (pkgDir.exists()) pkgDir.deleteRecursively()
        pkgDir.mkdirs()

        val staged = SplitApkManager.stageSplitSet(splitSet, pkgDir)
        val finalInspection = ApkInspector.inspectSplitSet(staged)
        val hasBase = finalInspection.splits.any { it.isBase }
        val splitComplete = hasBase && finalInspection.manifest.packageName.isNotBlank()
        val label = displayNameHint?.trim()?.takeIf { it.isNotEmpty() }
            ?: pkg.substringAfterLast('.').replaceFirstChar { it.uppercase() }

        val entry = OfflineLibraryEntry(
            packageName = pkg,
            displayName = label,
            versionName = finalInspection.manifest.versionName,
            versionCode = finalInspection.manifest.versionCode,
            signerCertSha256 = finalInspection.signing.signerCertSha256.orEmpty(),
            signerSubjectDn = finalInspection.signing.signerSubjectDn.orEmpty(),
            abis = finalInspection.allAbis.sorted(),
            splitCount = finalInspection.splits.size,
            splitFileNames = finalInspection.splits.map { it.fileName },
            totalSizeBytes = finalInspection.totalSizeBytes,
            splitComplete = splitComplete,
            sourceFormat = sourceFormat,
            relativeDir = safeDir,
            importedAtMs = System.currentTimeMillis()
        )

        val current = listEntries().filterNot { it.packageName == pkg }.toMutableList()
        current.add(0, entry)
        saveIndex(current)
        return OfflineLibraryImportResult(entry = entry, inspection = finalInspection, splitSet = staged)
    }

    @Synchronized
    fun listEntries(): List<OfflineLibraryEntry> {
        if (!indexFile.exists()) return emptyList()
        return runCatching {
            val root = StrictJsonParser.parseObject(indexFile.readBytes())
            @Suppress("UNCHECKED_CAST")
            val arr = root["entries"] as? List<Map<String, Any?>> ?: emptyList()
            arr.mapNotNull { m ->
                val pkg = (m["packageName"] as? String)?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                val relDir = (m["relativeDir"] as? String)?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
                if (!File(packagesDir, relDir).exists()) return@mapNotNull null
                OfflineLibraryEntry(
                    packageName = pkg,
                    displayName = (m["displayName"] as? String).orEmpty().ifBlank { pkg },
                    versionName = (m["versionName"] as? String).orEmpty(),
                    versionCode = (m["versionCode"] as? Number)?.toLong() ?: 0L,
                    signerCertSha256 = (m["signerCertSha256"] as? String).orEmpty(),
                    signerSubjectDn = (m["signerSubjectDn"] as? String).orEmpty(),
                    abis = (m["abis"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                    splitCount = (m["splitCount"] as? Number)?.toInt() ?: 1,
                    splitFileNames = (m["splitFileNames"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                    totalSizeBytes = (m["totalSizeBytes"] as? Number)?.toLong() ?: 0L,
                    splitComplete = (m["splitComplete"] as? Boolean) ?: true,
                    sourceFormat = (m["sourceFormat"] as? String).orEmpty().ifBlank { "APK" },
                    relativeDir = relDir,
                    importedAtMs = (m["importedAtMs"] as? Number)?.toLong() ?: 0L
                )
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun findEntry(packageName: String): OfflineLibraryEntry? =
        listEntries().firstOrNull { it.packageName == packageName }

    @Synchronized
    fun resolveSplitSet(packageName: String): SplitSet? {
        val entry = findEntry(packageName) ?: return null
        val dir = File(packagesDir, entry.relativeDir)
        if (!dir.exists() || !dir.isDirectory) return null
        val apks = dir.listFiles { f -> f.isFile && f.name.endsWith(".apk", ignoreCase = true) }?.toList().orEmpty()
        if (apks.isEmpty()) return null
        return runCatching { SplitApkManager.resolveFromFiles(apks) }.getOrNull()
    }

    @Synchronized
    fun removeEntry(packageName: String): Boolean {
        val existing = findEntry(packageName) ?: return false
        File(packagesDir, existing.relativeDir).deleteRecursively()
        val remaining = listEntries().filterNot { it.packageName == packageName }
        saveIndex(remaining)
        return true
    }

    private fun saveIndex(entries: List<OfflineLibraryEntry>) {
        fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
        val arr = entries.joinToString(",\n") { e ->
            val abisJson = e.abis.joinToString(",") { "\"${esc(it)}\"" }
            val filesJson = e.splitFileNames.joinToString(",") { "\"${esc(it)}\"" }
            """    {
      "packageName": "${esc(e.packageName)}",
      "displayName": "${esc(e.displayName)}",
      "versionName": "${esc(e.versionName)}",
      "versionCode": ${e.versionCode},
      "signerCertSha256": "${esc(e.signerCertSha256)}",
      "signerSubjectDn": "${esc(e.signerSubjectDn)}",
      "abis": [$abisJson],
      "splitCount": ${e.splitCount},
      "splitFileNames": [$filesJson],
      "totalSizeBytes": ${e.totalSizeBytes},
      "splitComplete": ${e.splitComplete},
      "sourceFormat": "${esc(e.sourceFormat)}",
      "relativeDir": "${esc(e.relativeDir)}",
      "importedAtMs": ${e.importedAtMs}
    }"""
        }
        storeRoot.mkdirs()
        indexFile.writeText("{\n  \"schemaVersion\": 1,\n  \"entries\": [\n$arr\n  ]\n}\n", StandardCharsets.UTF_8)
    }
}
