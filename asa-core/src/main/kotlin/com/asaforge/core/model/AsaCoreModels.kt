/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.model

import com.asaforge.guard.policy.PolicyMode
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
    val elfLoad16KbAligned: Boolean?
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
    val hasBpkAsset: Boolean,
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
    val errors: List<String>
)

data class ApkInspectionReport(
    val manifest: ManifestSummary,
    val splits: List<ApkEntrySummary>,
    val signing: SigningInfoSummary,
    val allAbis: Set<String>,
    val totalSizeBytes: Long,
    val hasBpkAsset: Boolean,
    val hasLibGameSo: Boolean,
    val hasAsaRuntimeConfig: Boolean,
    val deployedModuleIds: List<String>,
    val deployedModuleVersions: Map<String, Int> = emptyMap(),
    val detectedEngines: List<String> = emptyList(),
    val dexSummaries: List<DexFileSummary> = emptyList(),
    val topDexPackages: List<DexPackageCount> = emptyList()
)

enum class WildDarknessSignerStatus {
    ORIGINAL_PLAY_STORE,
    THIRD_PARTY_RESIGNED,
    UNKNOWN
}

data class WildDarknessCompatReport(
    val detected: Boolean,
    val packageName: String,
    val versionName: String,
    val versionCode: Long,
    val targetSdk: Int?,
    val splitCount: Int,
    val hasArm64Split: Boolean,
    val hasLibGameSo: Boolean,
    val hasBpkAsset: Boolean,
    val appComponentFactory: String?,
    val signerStatus: WildDarknessSignerStatus,
    val signerCertSha256: String?,
    val policyMode: PolicyMode,
    val eligibleForPatching: Boolean,
    val notes: List<String>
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
    val verifiedByApkVerifier: Boolean
)
