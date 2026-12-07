/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.OfflineLibraryStore
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetEvaluationReport
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.model.AsaModulePayload
import com.asaforge.module.registry.ModuleMatcher
import com.asaforge.module.registry.ModuleRegistryStore
import com.asaforge.module.registry.RegisteredModuleRecord
import com.asaforge.module.registry.TargetModuleMatchSummary
import java.io.File
import java.util.concurrent.ConcurrentHashMap

data class LibraryAppEntry(
    val packageName: String,
    val displayName: String,
    val icon: Drawable?,
    val versionName: String,
    val versionCode: Long,
    val abis: Set<String>,
    val splitCount: Int,
    val isInstalled: Boolean,
    val isImportedOffline: Boolean,
    val isGame: Boolean,
    val isBuiltInSandbox: Boolean,
    val isPatchedByAsaForge: Boolean,
    val hasCleanBaseline: Boolean,
    val hasReadyPatchedOutput: Boolean = false,
    val sourceFormat: String,
    val lastUpdatedMs: Long,
    val inspection: ApkInspectionReport?,
    val evaluation: TargetEvaluationReport,
    val matchSummary: TargetModuleMatchSummary
)

/**
 * Production Application Library Scanner combining:
 * 1. Installed apps & games discoverable via Android PackageManager (narrow MAIN/LAUNCHER query; 0 QUERY_ALL_PACKAGES)
 * 2. Uninstalled external .apk / .apks / .xapk / multi-split packages imported into OfflineLibraryStore
 *
 * Hides internal built-in sandboxes unless Developer Mode is explicitly enabled.
 */
object LibraryAppScanner {
    private val BUILTIN_SANDBOX_PACKAGES = setOf(
        TargetAuthorizationPolicy.SANDBOX_BASIC_PACKAGE,
        TargetAuthorizationPolicy.SANDBOX_SPLIT_PACKAGE,
        TargetAuthorizationPolicy.SANDBOX_LUA_PACKAGE,
        TargetAuthorizationPolicy.LEGACY_WILDRE_TARGET_PACKAGE
    )

    private data class CachedInspection(
        val signatureKey: String,
        val report: ApkInspectionReport
    )

    private val inspectionCache = ConcurrentHashMap<String, CachedInspection>()

    fun isBuiltInSandbox(packageName: String): Boolean = packageName in BUILTIN_SANDBOX_PACKAGES

    fun clearCacheFor(packageName: String) {
        inspectionCache.remove(packageName)
    }

    fun scanLibrary(
        context: Context,
        targetRegistry: TargetRegistryStore,
        moduleRegistry: ModuleRegistryStore,
        trustStore: PublisherTrustStore,
        offlineLibrary: OfflineLibraryStore,
        baselineVaultRoot: File,
        localTargetSignerSha: String,
        includeSandboxes: Boolean,
        deepInspectPackage: String? = null,
        patchedOutputsRoot: File? = null
    ): List<LibraryAppEntry> {
        val pm = context.packageManager
        val allRecords = moduleRegistry.listRecords()
        val moduleCandidates: List<Pair<RegisteredModuleRecord, AsaModulePayload?>> = allRecords.map { rec ->
            rec to moduleRegistry.loadRecordPayloadOrNull(rec)
        }
        val pkgsWithModules = allRecords.map { it.targetPackage }.toSet()
        val trustedFps = trustStore.getBuiltinFingerprints() + trustStore.getUserPinnedFingerprints()

        val entriesByPkg = linkedMapOf<String, LibraryAppEntry>()

        // 1. Discover installed launchable apps & games via PackageManager (MAIN/LAUNCHER)
        val mainIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolvedList = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0L))
            } else {
                @Suppress("DEPRECATION")
                pm.queryIntentActivities(mainIntent, 0)
            }
        }.getOrDefault(emptyList())

        val seenInstalled = linkedSetOf<String>()
        for (ri in resolvedList) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == context.packageName) continue
            if (!seenInstalled.add(pkg)) continue
            val isSandbox = isBuiltInSandbox(pkg)
            if (isSandbox && !includeSandboxes) continue

            val appInfo = ri.activityInfo?.applicationInfo
            val pkgInfo = runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0L))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
            }.getOrNull()

            val label = runCatching { ri.loadLabel(pm)?.toString() }.getOrNull()?.takeIf { it.isNotBlank() } ?: pkg
            val icon = runCatching { ri.loadIcon(pm) }.getOrNull()
            val vName = pkgInfo?.versionName ?: ""
            val vCode = if (pkgInfo != null) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) pkgInfo.longVersionCode
                else @Suppress("DEPRECATION") pkgInfo.versionCode.toLong()
            } else 0L
            val isGame = (appInfo != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && appInfo.category == ApplicationInfo.CATEGORY_GAME)
            val splitDirs = (appInfo?.splitPublicSourceDirs ?: appInfo?.splitSourceDirs)?.size ?: 0
            val splitCount = 1 + splitDirs
            val lastUpdated = pkgInfo?.lastUpdateTime ?: 0L

            val descriptor = targetRegistry.findDescriptor(pkg)
            val shouldDeepInspect = (pkg == deepInspectPackage) || (descriptor != null) || (pkg in pkgsWithModules)
            val inspection = if (shouldDeepInspect) {
                inspectInstalledCached(context, pkg)
            } else {
                inspectionCache[pkg]?.report
            }

            val signals = if (inspection != null) IntegritySignalScanner.scan(inspection) else emptyList()
            val abis = inspection?.allAbis ?: emptySet()
            val deployedVersions = inspection?.deployedModuleVersions ?: emptyMap()
            val isPatched = inspection != null &&
                inspection.hasAsaRuntimeConfig &&
                (localTargetSignerSha.isBlank() ||
                    inspection.signing.signerCertSha256.equals(localTargetSignerSha, ignoreCase = true) ||
                    deployedVersions.isNotEmpty())

            val eval = TargetEligibilityEvaluator.evaluate(
                packageName = pkg,
                targetVersionCode = vCode,
                targetAbis = abis,
                descriptor = descriptor,
                detectedSignals = signals,
                runtimeTested = false
            )
            val matchSummary = ModuleMatcher.matchForTarget(
                packageName = pkg,
                targetVersionCode = vCode,
                targetAbis = abis,
                deployedModuleVersions = deployedVersions,
                descriptor = descriptor,
                detectedSignals = signals,
                candidates = moduleCandidates,
                trustedFingerprints = trustedFps,
                runtimeTested = false
            )

            entriesByPkg[pkg] = LibraryAppEntry(
                packageName = pkg,
                displayName = label,
                icon = icon,
                versionName = vName,
                versionCode = vCode,
                abis = abis,
                splitCount = inspection?.splits?.size ?: splitCount,
                isInstalled = true,
                isImportedOffline = offlineLibrary.findEntry(pkg) != null,
                isGame = isGame,
                isBuiltInSandbox = isSandbox,
                isPatchedByAsaForge = isPatched,
                hasCleanBaseline = CleanBaselineVault.hasBaseline(pkg, baselineVaultRoot),
                hasReadyPatchedOutput = patchedOutputsRoot != null && File(patchedOutputsRoot, "$pkg/signed/base.apk").exists(),
                sourceFormat = if (splitCount > 1) "MULTI_SPLIT" else "APK",
                lastUpdatedMs = lastUpdated,
                inspection = inspection,
                evaluation = eval,
                matchSummary = matchSummary
            )
        }

        // 2. Merge imported uninstalled external APK / APKS / XAPK packages from OfflineLibraryStore
        for (off in offlineLibrary.listEntries()) {
            val pkg = off.packageName
            val isSandbox = isBuiltInSandbox(pkg)
            if (isSandbox && !includeSandboxes) continue
            if (pkg in entriesByPkg) continue

            val splitSet = offlineLibrary.resolveSplitSet(pkg)
            val inspection = if (splitSet != null) {
                inspectSplitSetCached(pkg, splitSet.allApks)
            } else null
            val signals = if (inspection != null) IntegritySignalScanner.scan(inspection) else emptyList()
            val abis = inspection?.allAbis ?: off.abis.toSet()
            val descriptor = targetRegistry.findDescriptor(pkg)
            val icon = splitSet?.baseApk?.let { loadArchiveIcon(pm, it) }
            val label = splitSet?.baseApk?.let { loadArchiveLabel(pm, it) } ?: off.displayName

            val eval = TargetEligibilityEvaluator.evaluate(
                packageName = pkg,
                targetVersionCode = off.versionCode,
                targetAbis = abis,
                descriptor = descriptor,
                detectedSignals = signals,
                runtimeTested = false
            )
            val matchSummary = ModuleMatcher.matchForTarget(
                packageName = pkg,
                targetVersionCode = off.versionCode,
                targetAbis = abis,
                deployedModuleVersions = emptyMap(),
                descriptor = descriptor,
                detectedSignals = signals,
                candidates = moduleCandidates,
                trustedFingerprints = trustedFps,
                runtimeTested = false
            )

            entriesByPkg[pkg] = LibraryAppEntry(
                packageName = pkg,
                displayName = label,
                icon = icon,
                versionName = off.versionName,
                versionCode = off.versionCode,
                abis = abis,
                splitCount = off.splitCount,
                isInstalled = false,
                isImportedOffline = true,
                isGame = false,
                isBuiltInSandbox = isSandbox,
                isPatchedByAsaForge = false,
                hasCleanBaseline = CleanBaselineVault.hasBaseline(pkg, baselineVaultRoot),
                hasReadyPatchedOutput = patchedOutputsRoot != null && File(patchedOutputsRoot, "$pkg/signed/base.apk").exists(),
                sourceFormat = off.sourceFormat,
                lastUpdatedMs = off.importedAtMs,
                inspection = inspection,
                evaluation = eval,
                matchSummary = matchSummary
            )
        }

        // 2.5. Preserve uninstalled targets that have a ready-to-install patched output or saved Clean Baseline
        // so uninstalling the original app during "Langkah 1: Hapus Versi Asli" never kicks the user out of Patch!
        val stagedPkgs = linkedSetOf<String>()
        patchedOutputsRoot?.listFiles()?.filter { it.isDirectory }?.forEach { dir ->
            if (File(dir, "signed/base.apk").exists()) stagedPkgs.add(dir.name)
        }
        baselineVaultRoot.listFiles()?.filter { it.isDirectory }?.forEach { dir ->
            if (CleanBaselineVault.hasBaseline(dir.name, baselineVaultRoot)) stagedPkgs.add(dir.name)
        }
        for (pkg in stagedPkgs) {
            val isSandbox = isBuiltInSandbox(pkg)
            if (isSandbox && !includeSandboxes) continue
            if (pkg in entriesByPkg) continue

            val signedDir = patchedOutputsRoot?.let { File(it, "$pkg/signed") }?.takeIf { File(it, "base.apk").exists() }
            val baselineDir = File(baselineVaultRoot, pkg).takeIf { CleanBaselineVault.hasBaseline(pkg, baselineVaultRoot) }
            val inspectDir = baselineDir ?: signedDir ?: continue
            val apks = inspectDir.listFiles()?.filter { it.isFile && it.name.endsWith(".apk", ignoreCase = true) }?.sortedBy { it.name }.orEmpty()
            if (apks.isEmpty()) continue

            val inspection = inspectSplitSetCached(pkg, apks)
            val baseApk = apks.firstOrNull { it.name.equals("base.apk", ignoreCase = true) } ?: apks.first()
            val signals = if (inspection != null) IntegritySignalScanner.scan(inspection) else emptyList()
            val abis = inspection?.allAbis ?: emptySet()
            val descriptor = targetRegistry.findDescriptor(pkg)
            val icon = loadArchiveIcon(pm, baseApk)
            val label = loadArchiveLabel(pm, baseApk) ?: descriptor?.displayName ?: pkg
            val vName = inspection?.manifest?.versionName.orEmpty()
            val vCode = inspection?.manifest?.versionCode ?: 0L
            val lastMod = signedDir?.let { File(it, "base.apk").lastModified() } ?: baseApk.lastModified()

            val eval = TargetEligibilityEvaluator.evaluate(
                packageName = pkg,
                targetVersionCode = vCode.takeIf { it > 0L },
                targetAbis = abis,
                descriptor = descriptor,
                detectedSignals = signals,
                runtimeTested = false
            )
            val matchSummary = ModuleMatcher.matchForTarget(
                packageName = pkg,
                targetVersionCode = vCode.takeIf { it > 0L },
                targetAbis = abis,
                deployedModuleVersions = emptyMap(),
                descriptor = descriptor,
                detectedSignals = signals,
                candidates = moduleCandidates,
                trustedFingerprints = trustedFps,
                runtimeTested = false
            )

            entriesByPkg[pkg] = LibraryAppEntry(
                packageName = pkg,
                displayName = label,
                icon = icon,
                versionName = vName,
                versionCode = vCode,
                abis = abis,
                splitCount = inspection?.splits?.size ?: apks.size,
                isInstalled = false,
                isImportedOffline = false,
                isGame = false,
                isBuiltInSandbox = isSandbox,
                isPatchedByAsaForge = false,
                hasCleanBaseline = baselineDir != null,
                hasReadyPatchedOutput = signedDir != null,
                sourceFormat = if (apks.size > 1) "MULTI_SPLIT" else "APK",
                lastUpdatedMs = lastMod,
                inspection = inspection,
                evaluation = eval,
                matchSummary = matchSummary
            )
        }

        // 3. When Developer Mode is ON, also include any built-in sandbox that isn't installed yet (so devs can import baseline)
        if (includeSandboxes) {
            for (desc in TargetRegistryStore.BUILTIN_DESCRIPTORS.filter { it.showInLauncherSwitcher }) {
                val pkg = desc.packageName
                if (pkg in entriesByPkg) continue
                val eval = TargetEligibilityEvaluator.evaluate(
                    packageName = pkg,
                    descriptor = desc,
                    runtimeTested = false
                )
                val matchSummary = ModuleMatcher.matchForTarget(
                    packageName = pkg,
                    targetVersionCode = null,
                    targetAbis = emptySet(),
                    descriptor = desc,
                    candidates = moduleCandidates,
                    trustedFingerprints = trustedFps,
                    runtimeTested = false
                )
                entriesByPkg[pkg] = LibraryAppEntry(
                    packageName = pkg,
                    displayName = desc.displayName,
                    icon = null,
                    versionName = "",
                    versionCode = 0L,
                    abis = desc.requiredAbis.toSet(),
                    splitCount = if (desc.isMultiSplit) 2 else 1,
                    isInstalled = false,
                    isImportedOffline = false,
                    isGame = false,
                    isBuiltInSandbox = true,
                    isPatchedByAsaForge = false,
                    hasCleanBaseline = CleanBaselineVault.hasBaseline(pkg, baselineVaultRoot),
                    sourceFormat = if (desc.isMultiSplit) "MULTI_SPLIT" else "APK",
                    lastUpdatedMs = 0L,
                    inspection = null,
                    evaluation = eval,
                    matchSummary = matchSummary
                )
            }
        }

        return entriesByPkg.values.toList()
    }

    private fun inspectInstalledCached(context: Context, pkg: String): ApkInspectionReport? {
        val splitSet = InstalledPackageHelper.findInstalledSplitSet(context, pkg) ?: return null
        return inspectSplitSetCached(pkg, splitSet.allApks)
    }

    private fun inspectSplitSetCached(pkg: String, apks: List<File>): ApkInspectionReport? {
        val sigKey = apks.joinToString("|") { "${it.name}:${it.length()}:${it.lastModified()}" }
        val existing = inspectionCache[pkg]
        if (existing != null && existing.signatureKey == sigKey) {
            return existing.report
        }
        val report = runCatching {
            val splitSet = com.asaforge.core.split.SplitApkManager.resolveFromFiles(apks)
            ApkInspector.inspectSplitSet(splitSet)
        }.getOrNull() ?: return null
        inspectionCache[pkg] = CachedInspection(sigKey, report)
        return report
    }

    private fun loadArchiveIcon(pm: PackageManager, baseApk: File): Drawable? = runCatching {
        val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(baseApk.absolutePath, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(baseApk.absolutePath, 0)
        }
        val ai = pi?.applicationInfo ?: return@runCatching null
        ai.sourceDir = baseApk.absolutePath
        ai.publicSourceDir = baseApk.absolutePath
        ai.loadIcon(pm)
    }.getOrNull()

    private fun loadArchiveLabel(pm: PackageManager, baseApk: File): String? = runCatching {
        val pi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(baseApk.absolutePath, PackageManager.PackageInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageArchiveInfo(baseApk.absolutePath, 0)
        }
        val ai = pi?.applicationInfo ?: return@runCatching null
        ai.sourceDir = baseApk.absolutePath
        ai.publicSourceDir = baseApk.absolutePath
        ai.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() }
    }.getOrNull()
}
