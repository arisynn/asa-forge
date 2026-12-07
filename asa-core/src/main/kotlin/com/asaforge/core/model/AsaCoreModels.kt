/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.model

import java.io.File

data class ManifestSummary(
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int?,
    val targetSdk: Int?,
    val appComponentFactory: String?,
    val splitName: String?,
    val debuggable: Boolean,
    val applicationClassName: String? = null,
    val extractNativeLibs: Boolean? = null,
    val permissions: List<String> = emptyList(),
    val activities: List<String> = emptyList(),
    val services: List<String> = emptyList(),
    val receivers: List<String> = emptyList(),
    val providers: List<String> = emptyList()
)

data class NativeLibInfo(
    val path: String,
    val abi: String,
    val sizeBytes: Long,
    val compressed: Boolean,
    val elf64: Boolean,
    val elfLoad16KbAligned: Boolean?,
    val signatureCheckHints: List<String> = emptyList()
)

data class DexFileSummary(
    val splitFileName: String,
    val entryName: String,
    val sizeBytes: Long,
    val dexVersion: String,
    val classDefCount: Int,
    val methodIdCount: Int,
    val stringIdCount: Int
)

data class DexPackageCount(
    val packagePrefix: String,
    val classCount: Int
)

data class AppClassSurface(
    val className: String,
    val subpackage: String,
    val fieldNames: List<String>,
    val methodNames: List<String>
)

data class ModdingSurfaceSummary(
    val appNamespacePrefix: String,
    val appOwnedClassCount: Int,
    val readableClassCount: Int,
    val obfuscatedClassCount: Int,
    val readabilityStatus: String,
    val subpackageCounts: List<DexPackageCount>,
    val notableClasses: List<AppClassSurface>,
    val assetExtensionCounts: Map<String, Int>,
    val notableConfigAssets: List<String>
)

data class ApkEntrySummary(
    val file: File,
    val fileName: String,
    val sizeBytes: Long,
    val sha256: String,
    val isBase: Boolean,
    val splitName: String?,
    val dexEntries: List<String>,
    val nativeLibs: List<String>,
    val abis: Set<String>,
    val hasAsaRuntimeConfig: Boolean,
    val totalEntryCount: Int = 0,
    val assetEntryCount: Int = 0,
    val sampleAssetPaths: List<String> = emptyList(),
    val nativeLibInfos: List<NativeLibInfo> = emptyList()
)

data class SigningInfoSummary(
    val verified: Boolean,
    val v1Scheme: Boolean,
    val v2Scheme: Boolean,
    val v3Scheme: Boolean,
    val signerSubjectDn: String?,
    val signerCertSha256: String?,
    val errors: List<String>,
    val signerIssuerDn: String? = null,
    val certSerialHex: String? = null,
    val certNotBeforeUtc: String? = null,
    val certNotAfterUtc: String? = null,
    val publicKeyAlgorithm: String? = null,
    val signatureAlgorithm: String? = null
)

data class ModuleSignatureRecord(
    val moduleId: String,
    val version: String,
    val versionCode: Int,
    val publisherKeySha256: String,
    val publisherTrustLevel: String
)

data class AppliedApkEntryRecord(
    val targetApk: String,
    val destinationPath: String,
    val sha256: String = "",
    val sizeBytes: Long = 0L
)

data class PatchManifestSummary(
    val schemaVersion: Int,
    val patchedAtUtc: String,
    val targetPackage: String,
    val targetVersionName: String,
    val targetVersionCode: Long,
    val splitCount: Int,
    val previousFactory: String,
    val patchedFactory: String,
    val elf16KbVerified: Boolean,
    val dexAligned4B: Boolean,
    val hostCollisionChecked: Boolean,
    val baselineSignatureVerified: Boolean,
    val baselineSignerSha256: String?,
    val moduleSignatures: List<ModuleSignatureRecord>,
    val payloadHashes: Map<String, String>,
    val hasDiagnosticsConfig: Boolean = false,
    val addedEntries: List<AppliedApkEntryRecord> = emptyList(),
    val replacedEntries: List<AppliedApkEntryRecord> = emptyList(),
    val removedEntries: List<String> = emptyList()
)

data class PayloadHashVerificationResult(
    val hasManifest: Boolean,
    val totalChecked: Int,
    val matchedCount: Int,
    val missingEntries: List<String> = emptyList(),
    val mismatchedEntries: List<String> = emptyList()
) {
    val allMatched: Boolean
        get() = hasManifest && totalChecked > 0 && missingEntries.isEmpty() && mismatchedEntries.isEmpty()
}

enum class ModdingCategory(val label: String) {
    ITEMS_INVENTORY_CRAFTING("Item, Inventory & Crafting"),
    NON_PREMIUM_CURRENCY("Mata Uang Gameplay Non-Premium"),
    LEVEL_EXP_STATS("Level, EXP & Statistik Karakter"),
    HP_STAMINA_DIFFICULTY("HP, Stamina & Tingkat Kesulitan"),
    GAME_SPEED("Kecepatan Permainan"),
    CAMERA_RENDERING_FPS_GRAPHICS("Kamera, Rendering, FPS & Grafis"),
    CONTROLS_GAMEPAD("Kontrol & Dukungan Gamepad"),
    LOCAL_GAMEPLAY_CONFIG("Konfigurasi Gameplay Lokal"),
    UI_THEME_ACCESSIBILITY("UI, Tema & Aksesibilitas")
}

enum class DifficultyLevel(val label: String) {
    LOW("Rendah"),
    MEDIUM("Sedang"),
    HIGH("Tinggi")
}

enum class RiskLevel(val label: String) {
    LOW("Rendah"),
    MEDIUM("Sedang"),
    HIGH("Tinggi")
}

enum class ConfidenceLevel(val label: String) {
    LOW("Rendah"),
    MEDIUM("Sedang"),
    HIGH("Tinggi")
}

enum class LocalityStatus(val label: String) {
    LIKELY_LOCAL("Kemungkinan Lokal"),
    SERVER_DEPENDENT("Server-Dependent"),
    UNKNOWN("Belum Diketahui")
}

data class ModdingCandidate(
    val category: ModdingCategory,
    val evidence: List<String>,
    val supportedPathFeasibility: String,
    val difficulty: DifficultyLevel,
    val crashRisk: RiskLevel,
    val confidence: ConfidenceLevel,
    val localityStatus: LocalityStatus,
    val notes: String
)

enum class ExcludedSystemCategory(val label: String) {
    MONETIZATION_BILLING("Pembelian & Monetisasi"),
    AUTHENTICATION_SERVER("Autentikasi & Layanan Server"),
    INTEGRITY_DRM("Proteksi Integritas & DRM")
}

data class ExcludedSystemFinding(
    val category: ExcludedSystemCategory,
    val evidence: List<String>,
    val separationNote: String
)

data class ModdingPotentialAnalysis(
    val runtimeVerified: Boolean = false,
    val staticDisclaimer: String,
    val hasInternetPermission: Boolean,
    val networkStackDetected: Boolean,
    val candidates: List<ModdingCandidate>,
    val excludedSystems: List<ExcludedSystemFinding>
)

data class ApkInspectionReport(
    val manifest: ManifestSummary,
    val splits: List<ApkEntrySummary>,
    val signing: SigningInfoSummary,
    val allAbis: Set<String>,
    val totalSizeBytes: Long,
    val hasAsaRuntimeConfig: Boolean,
    val deployedModuleIds: List<String>,
    val deployedModuleVersions: Map<String, Int> = emptyMap(),
    val detectedEngines: List<String> = emptyList(),
    val dexSummaries: List<DexFileSummary> = emptyList(),
    val topDexPackages: List<DexPackageCount> = emptyList(),
    val moddingSurface: ModdingSurfaceSummary? = null,
    val moddingPotential: ModdingPotentialAnalysis? = null,
    val patchManifest: PatchManifestSummary? = null,
    val payloadHashVerification: PayloadHashVerificationResult? = null
)

data class SplitSet(
    val baseApk: File,
    val splitApks: List<File>
) {
    val allApks: List<File> get() = listOf(baseApk) + splitApks
}

data class MultiModulePatchResult(
    val packageName: String,
    val originalFactory: String?,
    val patchedFactory: String,
    val bridgeDexName: String,
    val moduleDexById: Map<String, String>,
    val injectedNativeLibs: List<String>,
    val orderedModuleIds: List<String>,
    val outputDir: File,
    val signedSplitSet: SplitSet,
    val outputSha256ByName: Map<String, String>,
    val signerCertSha256: String,
    val verifiedByApkVerifier: Boolean,
    val addedEntries: List<AppliedApkEntryRecord> = emptyList(),
    val replacedEntries: List<AppliedApkEntryRecord> = emptyList(),
    val removedEntries: List<String> = emptyList(),
    val payloadHashVerification: PayloadHashVerificationResult? = null,
    val targetApkNames: List<String> = emptyList(),
    val signingSummariesByApk: Map<String, SigningInfoSummary> = emptyMap()
)
