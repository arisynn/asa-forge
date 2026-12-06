/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.guard.policy.IntegritySignal
import com.asaforge.guard.policy.SignalConfidence
import com.asaforge.guard.policy.TargetAuthorizationPolicy

/**
 * Generic read-only APK Integrity & Compatibility Signal Scanner.
 *
 * CRITICAL ANTI-FALSE-POSITIVE RULE:
 * - Heuristic observations (native libraries present, multi-split layout, Play Store signer, etc.)
 *   are strictly classified as SignalConfidence.INDICATION (advisory ONLY; NEVER triggers TECHNICALLY_BLOCKED).
 * - Only concrete, verified unbypassable runtime anti-tamper / integrity barriers emit SignalConfidence.VERIFIED_BARRIER.
 */
object IntegritySignalScanner {

    private val VERIFIED_ANTI_TAMPER_LIBS = mapOf(
        "libpairipcore.so" to "Google Play Pairip native integrity/anti-tamper wrapper detected.",
        "libDexHelper.so" to "Bangcle/SecNeo native DEX packer/anti-tamper wrapper detected.",
        "libjiagu.so" to "Qihoo 360 native DEX packer/anti-tamper wrapper detected."
    )

    fun scan(report: ApkInspectionReport): List<IntegritySignal> {
        val signals = mutableListOf<IntegritySignal>()
        val allNativeLibs = report.splits.flatMap { it.nativeLibs }
        val libFileNames = allNativeLibs.map { it.substringAfterLast('/') }.toSet()

        // 1. Concrete verified anti-tamper wrappers -> VERIFIED_BARRIER
        for ((soName, summary) in VERIFIED_ANTI_TAMPER_LIBS) {
            if (soName in libFileNames) {
                signals += IntegritySignal(
                    code = "VERIFIED_ANTI_TAMPER_LIB",
                    confidence = SignalConfidence.VERIFIED_BARRIER,
                    summary = summary,
                    evidence = soName
                )
            }
        }

        // 2. Verified reverse-engineered native signature/archive self-verification on com.ctugames.km2
        if (report.manifest.packageName == TargetAuthorizationPolicy.WILD_DARKNESS_PACKAGE &&
            report.hasLibGameSo && report.hasBpkAsset
        ) {
            signals += IntegritySignal(
                code = "VERIFIED_NATIVE_INTEGRITY_CHECK",
                confidence = SignalConfidence.VERIFIED_BARRIER,
                summary = "Verified native runtime integrity & packed archive self-check in libgame.so + assets/bpk.png (Asa Forge refuses integrity bypass).",
                evidence = "lib/arm64-v8a/libgame.so + assets/bpk.png"
            )
        }

        // 3. Heuristic / advisory INDICATIONs ONLY (NEVER block patching on their own!)
        if (allNativeLibs.isNotEmpty()) {
            signals += IntegritySignal(
                code = "NATIVE_LIBRARIES_PRESENT",
                confidence = SignalConfidence.INDICATION,
                summary = "Application ships ${allNativeLibs.size} native library entry(ies) across ${report.allAbis.sorted()}.",
                evidence = report.allAbis.sorted().joinToString(",")
            )
        }
        if (report.splits.size > 1) {
            signals += IntegritySignal(
                code = "MULTI_SPLIT_PACKAGE",
                confidence = SignalConfidence.INDICATION,
                summary = "Multi-split APK bundle (${report.splits.size} splits); uniform re-signing across all splits required.",
                evidence = "splits=${report.splits.size}"
            )
        }
        if (report.hasBpkAsset && report.manifest.packageName != TargetAuthorizationPolicy.WILD_DARKNESS_PACKAGE) {
            signals += IntegritySignal(
                code = "PACKED_ASSET_ARCHIVE_HINT",
                confidence = SignalConfidence.INDICATION,
                summary = "Custom packed asset archive detected (assets/bpk.png); verify asset format compatibility.",
                evidence = "assets/bpk.png"
            )
        }
        if (report.manifest.appComponentFactory != null) {
            signals += IntegritySignal(
                code = "CUSTOM_APP_COMPONENT_FACTORY",
                confidence = SignalConfidence.INDICATION,
                summary = "Host declares custom AppComponentFactory (${report.manifest.appComponentFactory}); explicit delegation preserved.",
                evidence = report.manifest.appComponentFactory
            )
        }

        return signals
    }
}
