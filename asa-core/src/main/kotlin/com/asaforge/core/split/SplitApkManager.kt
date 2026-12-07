/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.split

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.SplitSet
import java.io.File

object SplitApkManager {

    fun resolveFromPath(path: File, tempExtractDir: File): SplitSet = when {
        path.isDirectory -> resolveFromDirectory(path)
        BundleArchiveExtractor.isSingleApk(path) -> resolveFromFiles(listOf(path))
        else -> BundleArchiveExtractor.extractToSplitSet(path, tempExtractDir)
    }

    fun resolveFromFiles(apkFiles: List<File>): SplitSet {
        require(apkFiles.isNotEmpty()) { "No APK files supplied." }
        apkFiles.forEach { file ->
            require(file.exists() && file.isFile) { "APK does not exist: ${file.absolutePath}" }
        }

        val baseCandidates = apkFiles.filter { file ->
            ApkInspector.parseManifestFromApk(file).splitName.isNullOrEmpty()
        }
        require(baseCandidates.size == 1) {
            "Expected exactly 1 base APK, found ${baseCandidates.size}: ${baseCandidates.map { it.name }}"
        }

        val baseApk = baseCandidates.first()
        val basePackage = ApkInspector.parseManifestFromApk(baseApk).packageName
        val splits = apkFiles.filter { it != baseApk }.sortedBy { it.name }

        splits.forEach { split ->
            val splitPkg = ApkInspector.parseManifestFromApk(split).packageName
            require(splitPkg == basePackage) {
                "Split package mismatch: ${split.name} has '$splitPkg', expected '$basePackage'."
            }
        }
        return SplitSet(baseApk = baseApk, splitApks = splits)
    }

    fun resolveFromDirectory(dir: File): SplitSet {
        require(dir.exists() && dir.isDirectory) { "Directory does not exist: ${dir.absolutePath}" }
        val apks = dir.listFiles { f -> f.isFile && f.name.endsWith(".apk", ignoreCase = true) }
            ?.sortedBy { it.name }
            .orEmpty()
        return resolveFromFiles(apks)
    }

    fun stageSplitSet(source: SplitSet, stagingDir: File): SplitSet {
        if (stagingDir.exists()) stagingDir.deleteRecursively()
        stagingDir.mkdirs()

        val stagedBase = File(stagingDir, "base.apk")
        source.baseApk.copyTo(stagedBase, overwrite = true)

        val stagedSplits = source.splitApks.mapIndexed { idx, split ->
            val targetName = if (split.name.endsWith(".apk", ignoreCase = true)) split.name else "split_$idx.apk"
            val dst = File(stagingDir, targetName)
            split.copyTo(dst, overwrite = true)
            dst
        }
        return SplitSet(baseApk = stagedBase, splitApks = stagedSplits)
    }
}

/**
 * Immutable Clean Baseline Vault guaranteeing every re-package rebuilds from the unpatched original APK.
 */
object CleanBaselineVault {

    data class BaselineResolution(
        val splitSet: SplitSet,
        val capturedFresh: Boolean,
        val baselineSha256ByName: Map<String, String>
    )

    fun hasBaseline(packageName: String, vaultRoot: File): Boolean =
        File(File(vaultRoot, packageName), "base.apk").exists()

    fun resolveOrCapture(
        packageName: String,
        installedSplitSet: SplitSet?,
        vaultRoot: File
    ): BaselineResolution {
        val pkgDir = File(vaultRoot, packageName)
        val existingBase = File(pkgDir, "base.apk")
        if (existingBase.exists()) {
            val savedSet = SplitApkManager.resolveFromDirectory(pkgDir)
            val report = ApkInspector.inspectSplitSet(savedSet)
            require(!report.hasAsaRuntimeConfig) {
                "Stored baseline for $packageName is contaminated; clear baseline and reinstall unpatched target."
            }
            return BaselineResolution(
                splitSet = savedSet,
                capturedFresh = false,
                baselineSha256ByName = savedSet.allApks.associate { it.name to ApkInspector.sha256Hex(it) }
            )
        }

        val installed = requireNotNull(installedSplitSet) {
            "Paket dasar untuk $packageName belum tersimpan dan aplikasi belum terpasang. Pasang aplikasi asli terlebih dahulu."
        }
        val installedReport = ApkInspector.inspectSplitSet(installed)
        require(!installedReport.hasAsaRuntimeConfig) {
            "Aplikasi $packageName sudah termodifikasi dan belum punya paket dasar bersih. Pasang ulang versi asli sekali."
        }
        val captured = SplitApkManager.stageSplitSet(installed, pkgDir)
        return BaselineResolution(
            splitSet = captured,
            capturedFresh = true,
            baselineSha256ByName = captured.allApks.associate { it.name to ApkInspector.sha256Hex(it) }
        )
    }

    data class OfflineBundleImportResult(
        val packageName: String,
        val splitSet: SplitSet,
        val inspectionReport: ApkInspectionReport
    )

    /**
     * Imports an unpatched offline .apk, .apks, or .xapk directly into the locked Clean Baseline Vault
     * without requiring the target application to be pre-installed on the device.
     */
    fun importOfflineBundle(
        bundleFile: File,
        vaultRoot: File,
        expectedPackageName: String? = null
    ): OfflineBundleImportResult {
        val tempDir = File(vaultRoot, ".tmp_import_${System.currentTimeMillis()}")
        try {
            val extracted = BundleArchiveExtractor.extractToSplitSet(bundleFile, tempDir)
            val report = ApkInspector.inspectSplitSet(extracted)
            val pkg = report.manifest.packageName
            if (expectedPackageName != null && pkg != expectedPackageName) {
                throw IllegalArgumentException(
                    "Imported bundle belongs to '$pkg', expected '$expectedPackageName'."
                )
            }
            require(!report.hasAsaRuntimeConfig) {
                "Imported bundle for '$pkg' is already patched by Asa Forge; Clean Baseline requires an unpatched original APK/bundle."
            }
            val pkgDir = File(vaultRoot, pkg)
            val staged = SplitApkManager.stageSplitSet(extracted, pkgDir)
            return OfflineBundleImportResult(
                packageName = pkg,
                splitSet = staged,
                inspectionReport = ApkInspector.inspectSplitSet(staged)
            )
        } finally {
            tempDir.deleteRecursively()
        }
    }

    fun clearBaseline(packageName: String, vaultRoot: File) {
        File(vaultRoot, packageName).takeIf { it.exists() }?.deleteRecursively()
    }
}
