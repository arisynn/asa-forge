/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.android.apksig.ApkVerifier
import com.asaforge.core.model.ApkEntrySummary
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.ManifestSummary
import com.asaforge.core.model.SigningInfoSummary
import com.asaforge.core.model.SplitSet
import com.asaforge.core.model.WildDarknessCompatReport
import com.asaforge.core.model.WildDarknessSignerStatus
import com.asaforge.guard.policy.PolicyMode
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/**
 * Strictly read-only APK & Split APK Inspector + The Wild Darkness Read-Only Compat Validator.
 */
object ApkInspector {
    const val RUNTIME_CONFIG_ASSET = "assets/asaforge/runtime-config.json"
    const val LEGACY_MODULE_MANIFEST_ASSET = "assets/patcher/module-manifest.json"
    const val BPK_ASSET = "assets/bpk.png"
    const val LIB_GAME_ARM64 = "lib/arm64-v8a/libgame.so"

    fun inspectSingle(apkFile: File): ApkInspectionReport =
        inspectSplitSet(SplitSet(baseApk = apkFile, splitApks = emptyList()))

    fun inspectSplitSet(splitSet: SplitSet): ApkInspectionReport {
        val baseManifest = parseManifestFromApk(splitSet.baseApk)
        val summaries = splitSet.allApks.map { file ->
            inspectApkFile(file, isBase = (file == splitSet.baseApk))
        }
        val signing = verifySigning(splitSet.baseApk)
        val allAbis = summaries.flatMap { it.abis }.toSet()
        val totalSize = summaries.sumOf { it.sizeBytes }
        val hasBpk = summaries.any { it.hasBpkAsset }
        val hasLibGame = summaries.any { LIB_GAME_ARM64 in it.nativeLibs }
        val hasRuntimeConfig = summaries.any { it.hasAsaRuntimeConfig }
        val deployedVersions = readDeployedModuleVersions(splitSet.baseApk)
        val deployedIds = deployedVersions.keys.toList()

        return ApkInspectionReport(
            manifest = baseManifest,
            splits = summaries,
            signing = signing,
            allAbis = allAbis,
            totalSizeBytes = totalSize,
            hasBpkAsset = hasBpk,
            hasLibGameSo = hasLibGame,
            hasAsaRuntimeConfig = hasRuntimeConfig,
            deployedModuleIds = deployedIds,
            deployedModuleVersions = deployedVersions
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

    private fun inspectApkFile(file: File, isBase: Boolean): ApkEntrySummary {
        val dexEntries = mutableListOf<String>()
        val nativeLibs = mutableListOf<String>()
        val abis = mutableSetOf<String>()
        var hasBpk = false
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
                val name = entries.nextElement().name
                when {
                    name.matches(Regex("^classes\\d*\\.dex$")) -> dexEntries += name
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        nativeLibs += name
                        val parts = name.split('/')
                        if (parts.size >= 3) abis += parts[1]
                    }
                    name == BPK_ASSET -> hasBpk = true
                    name == RUNTIME_CONFIG_ASSET || name == LEGACY_MODULE_MANIFEST_ASSET -> hasRuntimeConfig = true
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
            hasBpkAsset = hasBpk,
            hasAsaRuntimeConfig = hasRuntimeConfig
        )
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

object WildDarknessReadOnlyValidator {
    const val PACKAGE_NAME = TargetAuthorizationPolicy.WILD_DARKNESS_PACKAGE
    const val VERIFIED_BASELINE_VERSION = "1.4.31"
    const val VERIFIED_BASELINE_CODE = 1431L
    const val ORIGINAL_PLAY_STORE_CERT_SHA256 =
        "0F:24:3E:F0:72:90:61:77:FD:1A:CF:3D:9A:93:4A:63:0D:9F:16:BC:38:C0:B8:19:81:29:F1:86:B9:45:B8:29"

    fun validate(report: ApkInspectionReport): WildDarknessCompatReport {
        val manifest = report.manifest
        val notes = mutableListOf<String>()

        if (manifest.packageName != PACKAGE_NAME) {
            notes += "Inspected package '${manifest.packageName}' is not $PACKAGE_NAME."
            return WildDarknessCompatReport(
                detected = false,
                packageName = manifest.packageName,
                versionName = manifest.versionName,
                versionCode = manifest.versionCode,
                targetSdk = manifest.targetSdk,
                splitCount = report.splits.size,
                hasArm64Split = "arm64-v8a" in report.allAbis,
                hasLibGameSo = report.hasLibGameSo,
                hasBpkAsset = report.hasBpkAsset,
                appComponentFactory = manifest.appComponentFactory,
                signerStatus = WildDarknessSignerStatus.UNKNOWN,
                signerCertSha256 = report.signing.signerCertSha256,
                policyMode = PolicyMode.READ_ONLY_INSPECT,
                eligibleForPatching = false,
                notes = notes
            )
        }

        val normalizedSha = report.signing.signerCertSha256?.uppercase()
        val signerStatus = when {
            normalizedSha == null -> WildDarknessSignerStatus.UNKNOWN
            normalizedSha == ORIGINAL_PLAY_STORE_CERT_SHA256 -> WildDarknessSignerStatus.ORIGINAL_PLAY_STORE
            else -> WildDarknessSignerStatus.THIRD_PARTY_RESIGNED
        }

        notes += if (manifest.versionName == VERIFIED_BASELINE_VERSION && manifest.versionCode == VERIFIED_BASELINE_CODE) {
            "Matches verified RE baseline v1.4.31 (code 1431)."
        } else {
            "Version ${manifest.versionName} (${manifest.versionCode}) differs from verified baseline v1.4.31 (1431)."
        }

        val hasArm64 = "arm64-v8a" in report.allAbis
        notes += if (hasArm64 && report.hasLibGameSo) {
            "ARM64 Bla Engine native binary (lib/arm64-v8a/libgame.so) detected."
        } else {
            "Missing expected arm64-v8a libgame.so split."
        }

        notes += if (report.hasBpkAsset) {
            "Packed Lua & asset archive (assets/bpk.png) detected."
        } else {
            "assets/bpk.png not found in base APK."
        }

        notes += when (signerStatus) {
            WildDarknessSignerStatus.ORIGINAL_PLAY_STORE -> "Original Play Store signer (CN=TripleSlots) verified."
            WildDarknessSignerStatus.THIRD_PARTY_RESIGNED -> "Re-signed third-party certificate (${report.signing.signerSubjectDn})."
            WildDarknessSignerStatus.UNKNOWN -> "Signing certificate unresolved."
        }
        notes += "POLICY ENFORCED: READ-ONLY inspection only (independent of module publisher trust)."

        return WildDarknessCompatReport(
            detected = true,
            packageName = manifest.packageName,
            versionName = manifest.versionName,
            versionCode = manifest.versionCode,
            targetSdk = manifest.targetSdk,
            splitCount = report.splits.size,
            hasArm64Split = hasArm64,
            hasLibGameSo = report.hasLibGameSo,
            hasBpkAsset = report.hasBpkAsset,
            appComponentFactory = manifest.appComponentFactory,
            signerStatus = signerStatus,
            signerCertSha256 = normalizedSha,
            policyMode = PolicyMode.READ_ONLY_INSPECT,
            eligibleForPatching = false,
            notes = notes
        )
    }
}
