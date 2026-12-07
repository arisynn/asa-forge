/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.guard.policy.EvidenceStage
import com.asaforge.guard.policy.IntegritySignal
import com.asaforge.guard.policy.SignalConfidence

/**
 * Generic, zero-hardcode static APK Integrity & Structural Signal Scanner.
 *
 * STRICT ANTI-FALSE-POSITIVE & HONESTY RULES:
 * 1. ZERO hardcoded package-name rules. Every APK is scanned purely from its artifact structure.
 * 2. Filename-only protection/packer detections (e.g., libpairipcore.so, libDexHelper.so,
 *    libjiagu.so, libtersafe.so), native library presence, multi-split layout, and custom
 *    AppComponentFactory are strictly emitted as SignalConfidence.INDICATION with
 *    EvidenceStage.STATIC_HEURISTIC. Static scanning NEVER claims runtime incompatibility
 *    before runtime testing has occurred.
 * 3. SignalConfidence.VERIFIED_BARRIER is emitted ONLY for deterministic structural/format
 *    impossibilities proven directly from APK bytes (EvidenceStage.STATIC_STRUCTURAL_PROOF).
 */
object IntegritySignalScanner {

    private val PROTECTION_WRAPPER_HINTS = mapOf(
        "libpairipcore.so" to "Static filename indication of Google Play Pairip library (runtime impact not tested statically).",
        "libDexHelper.so" to "Static filename indication of Bangcle/SecNeo DEX wrapper (runtime impact not tested statically).",
        "libjiagu.so" to "Static filename indication of Qihoo 360 wrapper (runtime impact not tested statically).",
        "libtersafe.so" to "Static filename indication of Tencent TerSafe library (runtime impact not tested statically)."
    )

    fun scan(report: ApkInspectionReport): List<IntegritySignal> {
        val signals = mutableListOf<IntegritySignal>()
        val allNativeLibs = report.splits.flatMap { it.nativeLibs }
        val libFileNames = allNativeLibs.map { it.substringAfterLast('/') }.toSet()

        // 1. Deterministic static structural proofs ONLY (provable directly from APK bytes without running app)
        if (report.splits.none { it.isBase }) {
            signals += IntegritySignal(
                code = "MISSING_BASE_APK",
                confidence = SignalConfidence.VERIFIED_BARRIER,
                summary = "Split set contains no base APK; packaging is structurally impossible.",
                evidence = "splits=${report.splits.map { it.fileName }}",
                stage = EvidenceStage.STATIC_STRUCTURAL_PROOF
            )
        }
        if (report.manifest.packageName.isBlank()) {
            signals += IntegritySignal(
                code = "INVALID_MANIFEST_PACKAGE",
                confidence = SignalConfidence.VERIFIED_BARRIER,
                summary = "AndroidManifest.xml declares no valid package name.",
                evidence = "packageName=<blank>",
                stage = EvidenceStage.STATIC_STRUCTURAL_PROOF
            )
        }
        if (report.splits.all { it.dexEntries.isEmpty() }) {
            signals += IntegritySignal(
                code = "MISSING_DEX_PAYLOAD",
                confidence = SignalConfidence.VERIFIED_BARRIER,
                summary = "APK contains zero DEX entries; cannot attach Android DEX bridge runtime.",
                evidence = "dexCount=0",
                stage = EvidenceStage.STATIC_STRUCTURAL_PROOF
            )
        }

        // 2. Static protection indications ONLY (advisory; NEVER blocks patching or claims runtime failure!)
        for ((soName, summary) in PROTECTION_WRAPPER_HINTS) {
            if (soName in libFileNames) {
                signals += IntegritySignal(
                    code = "PROTECTION_WRAPPER_LIB_HINT",
                    confidence = SignalConfidence.INDICATION,
                    summary = summary,
                    evidence = soName,
                    stage = EvidenceStage.STATIC_HEURISTIC
                )
            }
        }
        val nativeSigHintsByLib = linkedMapOf<String, LinkedHashSet<String>>()
        for (lib in report.splits.flatMap { it.nativeLibInfos }) {
            if (lib.signatureCheckHints.isNotEmpty()) {
                val libName = lib.path.substringAfterLast('/')
                nativeSigHintsByLib.getOrPut(libName) { LinkedHashSet() }.addAll(lib.signatureCheckHints)
            }
        }
        for ((libName, hints) in nativeSigHintsByLib) {
            signals += IntegritySignal(
                code = "NATIVE_SIGNATURE_CHECK_INDICATION",
                confidence = SignalConfidence.INDICATION,
                summary = "Indikasi statis pengecekan tanda tangan APK pada library native $libName (dampak runtime belum diuji; re-signing berpotensi menyebabkan gagal buka).",
                evidence = "$libName: ${hints.joinToString("; ")}",
                stage = EvidenceStage.STATIC_HEURISTIC
            )
        }
        if (allNativeLibs.isNotEmpty()) {
            signals += IntegritySignal(
                code = "NATIVE_LIBRARIES_PRESENT",
                confidence = SignalConfidence.INDICATION,
                summary = "Application ships ${allNativeLibs.size} native library entry(ies) across ${report.allAbis.sorted()}.",
                evidence = report.allAbis.sorted().joinToString(","),
                stage = EvidenceStage.STATIC_HEURISTIC
            )
        }
        if (report.splits.size > 1) {
            signals += IntegritySignal(
                code = "MULTI_SPLIT_PACKAGE",
                confidence = SignalConfidence.INDICATION,
                summary = "Multi-split APK bundle (${report.splits.size} splits); uniform re-signing across all splits required.",
                evidence = "splits=${report.splits.size}",
                stage = EvidenceStage.STATIC_HEURISTIC
            )
        }
        if (report.manifest.appComponentFactory != null) {
            signals += IntegritySignal(
                code = "CUSTOM_APP_COMPONENT_FACTORY",
                confidence = SignalConfidence.INDICATION,
                summary = "Host declares custom AppComponentFactory (${report.manifest.appComponentFactory}); explicit delegation preserved.",
                evidence = report.manifest.appComponentFactory,
                stage = EvidenceStage.STATIC_HEURISTIC
            )
        }

        return signals
    }
}
