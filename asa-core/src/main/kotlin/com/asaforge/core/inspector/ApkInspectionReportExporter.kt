/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.AuthorizationStatus
import com.asaforge.guard.policy.TargetEvaluationReport
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale

enum class InspectionExportFormat(val extension: String, val mimeType: String, val label: String) {
    MARKDOWN("md", "text/markdown", "Markdown (.md)"),
    TEXT("txt", "text/plain", "Plain Text (.txt)")
}

/**
 * Formats read-only APK inspection & AsaGuard evaluation results into clean Markdown (.md)
 * or Plain Text (.txt) reports suitable for sharing, archiving, or review.
 */
object ApkInspectionReportExporter {

    private val UTC_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).withZone(ZoneOffset.UTC)

    fun defaultFileName(report: ApkInspectionReport, format: InspectionExportFormat): String {
        val safePkg = report.manifest.packageName.ifBlank { "unknown" }.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val safeVer = report.manifest.versionName.ifBlank { report.manifest.versionCode.toString() }
            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return "${safePkg}_v${safeVer}_inspect.${format.extension}"
    }

    fun format(
        format: InspectionExportFormat,
        displayName: String,
        report: ApkInspectionReport,
        evaluation: TargetEvaluationReport? = null,
        matchedModuleSummaries: List<String> = emptyList(),
        exportedAtUtc: String = UTC_FORMATTER.format(Instant.now())
    ): String = when (format) {
        InspectionExportFormat.MARKDOWN -> formatMarkdown(displayName, report, evaluation, matchedModuleSummaries, exportedAtUtc)
        InspectionExportFormat.TEXT -> formatPlainText(displayName, report, evaluation, matchedModuleSummaries, exportedAtUtc)
    }

    private fun formatMarkdown(
        displayName: String,
        report: ApkInspectionReport,
        evaluation: TargetEvaluationReport?,
        matchedModuleSummaries: List<String>,
        exportedAtUtc: String
    ): String = buildString {
        val m = report.manifest
        val s = report.signing
        appendLine("# Laporan Inspeksi APK: $displayName")
        appendLine()
        appendLine("- **Dibuat:** $exportedAtUtc")
        appendLine("- **Tool:** Asa Forge APK Inspector")
        appendLine()

        appendLine("## 1. Ringkasan Aplikasi")
        appendLine()
        appendLine("| Atribut | Nilai |")
        appendLine("|---|---|")
        appendLine("| Nama Aplikasi | ${escMd(displayName)} |")
        appendLine("| Package Name | `${m.packageName}` |")
        appendLine("| Versi | `${m.versionName.ifBlank { "n/a" }}` (`versionCode = ${m.versionCode}`) |")
        appendLine("| SDK | `minSdk = ${m.minSdk ?: "?"}`, `targetSdk = ${m.targetSdk ?: "?"}` |")
        appendLine("| Application Class | `${m.applicationClassName ?: "(default)"}` |")
        appendLine("| AppComponentFactory | `${m.appComponentFactory ?: "(none)"}` |")
        appendLine("| Debuggable | `${m.debuggable}` |")
        appendLine("| extractNativeLibs | `${m.extractNativeLibs?.toString() ?: "(default)"}` |")
        appendLine("| ABI | `${report.allAbis.sorted().joinToString(", ").ifEmpty { "noarch" }}` |")
        appendLine("| Engine / Stack | ${report.detectedEngines.joinToString(", ").ifEmpty { "Android JVM/DEX" }} |")
        appendLine("| Total Ukuran | ${formatBytes(report.totalSizeBytes)} (${report.splits.size} APK) |")
        appendLine()

        if (evaluation != null) {
            appendLine("## 2. Evaluasi AsaGuard (4 Sumbu)")
            appendLine()
            appendLine("- **Status:** `${evaluation.status.name}` (${evaluation.status.labelId})")
            appendLine("- **Dapat Dipatch:** `${evaluation.canPatch}`")
            appendLine("- **Kebijakan:** `${evaluation.policy.decision.name}`")
            val authMd = if (
                evaluation.authorization.status == AuthorizationStatus.AUTHORIZED &&
                evaluation.authorization.basis != null &&
                evaluation.authorization.basis != AuthorizationBasis.UNVERIFIED_THIRD_PARTY
            ) "`${evaluation.authorization.basis!!.name}`" else "-"
            appendLine("- **Otorisasi:** $authMd")
            appendLine("- **Teknis:** `${evaluation.technical.status.name}` (`runtimeTested = ${evaluation.technical.runtimeTested}`)")
            appendLine("- **Alasan:** ${evaluation.primaryReason}")
            if (evaluation.protectionIndications.isNotEmpty()) {
                appendLine("- **Indikasi Statis (Non-Blokir):**")
                for (sig in evaluation.protectionIndications) {
                    appendLine("  - `${sig.code}` (${sig.stage.name}): ${sig.summary}")
                }
            }
            if (evaluation.verifiedBarriers.isNotEmpty()) {
                appendLine("- **Penghalang Terverifikasi:**")
                for (sig in evaluation.verifiedBarriers) {
                    appendLine("  - `${sig.code}` (${sig.stage.name}): ${sig.summary}")
                }
            }
            appendLine()
        }

        report.moddingPotential?.let { mp ->
            appendLine("## 3. Analisis Potensi Mod (Statis • Read-Only)")
            appendLine()
            appendLine("> **Catatan Penting:** ${mp.staticDisclaimer}")
            appendLine()
            appendLine("- **Verifikasi Runtime:** `${mp.runtimeVerified}` (analisis statis saja, tanpa modifikasi APK)")
            appendLine("- **Izin `INTERNET`:** `${mp.hasInternetPermission}` | **Stack Jaringan Terdeteksi:** `${mp.networkStackDetected}`")
            appendLine("- **Kandidat Teridentifikasi:** ${mp.candidates.size} kategori")
            appendLine()
            if (mp.candidates.isEmpty()) {
                appendLine("Tidak ada kandidat modifikasi gameplay lokal yang terdeteksi secara statis.")
                appendLine()
            } else {
                for (c in mp.candidates) {
                    appendLine("### ${c.category.label}")
                    appendLine()
                    appendLine("- **Kemungkinan Modifikasi (Jalur Didukung):** ${c.supportedPathFeasibility}")
                    appendLine("- **Tingkat Kesulitan:** ${c.difficulty.label} | **Risiko Crash:** ${c.crashRisk.label} | **Keyakinan:** ${c.confidence.label}")
                    appendLine("- **Status Lokalitas:** `${c.localityStatus.label}`")
                    appendLine("- **Catatan:** ${c.notes}")
                    appendLine("- **Bukti Struktur (Class / Field / Method / Konfigurasi):**")
                    for (ev in c.evidence) {
                        appendLine("  - `$ev`")
                    }
                    appendLine()
                }
            }
            appendLine("### Sistem Terpisah (Di Luar Kandidat Gameplay Lokal)")
            appendLine()
            if (mp.excludedSystems.isEmpty()) {
                appendLine("Tidak ditemukan indikasi statis sistem pembelian, autentikasi/server, monetisasi, atau proteksi integritas.")
                appendLine()
            } else {
                for (ex in mp.excludedSystems) {
                    appendLine("- **${ex.category.label}** — ${ex.separationNote}")
                    for (ev in ex.evidence) {
                        appendLine("  - `$ev`")
                    }
                }
                appendLine()
            }
        }

        report.moddingSurface?.let { ms ->
            appendLine("## 4. Permukaan Mod & Struktur Class Aplikasi (Generic)")
            appendLine()
            appendLine("- **Namespace Aplikasi:** `${ms.appNamespacePrefix.ifEmpty { m.packageName }}`")
            appendLine("- **Keterbacaan DEX:** ${ms.readabilityStatus}")
            appendLine("- **Class Milik Aplikasi:** ${ms.appOwnedClassCount} total (${ms.readableClassCount} readable, ${ms.obfuscatedClassCount} pendek/ter-obfuscate)")
            if (ms.subpackageCounts.isNotEmpty()) {
                appendLine()
                appendLine("### Subpackage Milik Aplikasi")
                appendLine()
                for (sp in ms.subpackageCounts) {
                    appendLine("- `${sp.packagePrefix}` — ${sp.classCount} class")
                }
            }
            if (ms.notableClasses.isNotEmpty()) {
                appendLine()
                appendLine("### Class Utama & Simbol (Field / Method)")
                appendLine()
                for (cls in ms.notableClasses) {
                    appendLine("- **`${cls.className}`** (`${cls.subpackage}`)")
                    if (cls.fieldNames.isNotEmpty()) {
                        appendLine("  - Fields: ${cls.fieldNames.joinToString(", ") { "`$it`" }}")
                    }
                    if (cls.methodNames.isNotEmpty()) {
                        appendLine("  - Methods: ${cls.methodNames.joinToString(", ") { "`$it`" }}")
                    }
                }
            }
            if (ms.assetExtensionCounts.isNotEmpty()) {
                appendLine()
                appendLine("### Distribusi Ekstensi `assets/`")
                appendLine()
                appendLine(ms.assetExtensionCounts.entries.joinToString(", ") { "`${it.key}` (${it.value})" })
            }
            if (ms.notableConfigAssets.isNotEmpty()) {
                appendLine()
                appendLine("### Aset Konfigurasi / Skrip / Data (`assets/`)")
                appendLine()
                for (a in ms.notableConfigAssets) {
                    appendLine("- `$a`")
                }
            }
            appendLine()
        }

        appendLine("## 5. Inventaris Split APK & Integritas")
        appendLine()
        appendLine("| File | Tipe | Ukuran | DEX | Native `.so` | SHA-256 |")
        appendLine("|---|---|---:|---:|---:|---|")
        for (sp in report.splits) {
            val typeLbl = if (sp.isBase) "Base" else (sp.splitName ?: "Split")
            appendLine(
                "| `${sp.fileName}` | $typeLbl | ${formatBytes(sp.sizeBytes)} | " +
                    "${sp.dexEntries.size} | ${sp.nativeLibs.size} | `${sp.sha256}` |"
            )
        }
        appendLine()

        appendLine("## 6. Sertifikat & Verifikasi Tanda Tangan Digital")
        appendLine()
        appendLine("- **Terverifikasi:** `${s.verified}`")
        appendLine("- **Skema:** v1=`${s.v1Scheme}`, v2=`${s.v2Scheme}`, v3=`${s.v3Scheme}`")
        appendLine("- **Subject DN:** `${s.signerSubjectDn ?: "n/a"}`")
        if (!s.signerIssuerDn.isNullOrBlank()) {
            appendLine("- **Issuer DN:** `${s.signerIssuerDn}`")
        }
        if (!s.certSerialHex.isNullOrBlank()) {
            appendLine("- **Serial Number (Hex):** `${s.certSerialHex}`")
        }
        if (!s.certNotBeforeUtc.isNullOrBlank() || !s.certNotAfterUtc.isNullOrBlank()) {
            appendLine("- **Masa Berlaku:** `${s.certNotBeforeUtc ?: "?"}` s/d `${s.certNotAfterUtc ?: "?"}`")
        }
        if (!s.publicKeyAlgorithm.isNullOrBlank() || !s.signatureAlgorithm.isNullOrBlank()) {
            appendLine("- **Algoritma Kunci / Tanda Tangan:** `${s.publicKeyAlgorithm ?: "?"}` / `${s.signatureAlgorithm ?: "?"}`")
        }
        appendLine("- **Signer SHA-256:** `${s.signerCertSha256 ?: "n/a"}`")
        if (s.errors.isNotEmpty()) {
            appendLine("- **Error Verifikasi:** ${s.errors.joinToString("; ")}")
        }
        appendLine()

        val allNativeInfos = report.splits.flatMap { it.nativeLibInfos }
        appendLine("## 7. Native Libraries & Kompatibilitas 16 KB (${allNativeInfos.size})")
        appendLine()
        if (allNativeInfos.isEmpty()) {
            appendLine("Tidak ada native library (`.so`).")
        } else {
            appendLine("| Library | ABI | Ukuran | Kompresi | ELF 16 KB | Indikasi Sign-Check |")
            appendLine("|---|---|---:|---|---|---|")
            for (lib in allNativeInfos) {
                val alignStr = when (lib.elfLoad16KbAligned) {
                    true -> "OK (16 KB)"
                    false -> "Belum 16 KB"
                    null -> if (lib.elf64) "n/a" else "32-bit"
                }
                val sigHintStr = if (lib.signatureCheckHints.isEmpty()) {
                    "-"
                } else {
                    escMd(lib.signatureCheckHints.joinToString("; "))
                }
                appendLine(
                    "| `${lib.path.substringAfterLast('/')}` | `${lib.abi}` | ${formatBytes(lib.sizeBytes)} | " +
                        "${if (lib.compressed) "Compressed" else "Stored"} | $alignStr | $sigHintStr |"
                )
            }
        }
        appendLine()

        appendLine("## 8. Ringkasan DEX & Paket Utama")
        appendLine()
        if (report.dexSummaries.isEmpty()) {
            appendLine("Tidak ada file DEX terdeteksi.")
        } else {
            appendLine("| Split | File DEX | Versi | Ukuran | Classes | Methods | Strings |")
            appendLine("|---|---|---|---:|---:|---:|---:|")
            for (d in report.dexSummaries) {
                appendLine(
                    "| `${d.splitFileName}` | `${d.entryName}` | `${d.dexVersion}` | " +
                        "${formatBytes(d.sizeBytes)} | ${d.classDefCount} | ${d.methodIdCount} | ${d.stringIdCount} |"
                )
            }
            if (report.topDexPackages.isNotEmpty()) {
                appendLine()
                appendLine("### Paket DEX Terbanyak")
                appendLine()
                for (pkg in report.topDexPackages) {
                    appendLine("- `${pkg.packagePrefix}` — ${pkg.classCount} class")
                }
            }
        }
        appendLine()

        appendLine("## 9. Manifest: Izin & Komponen")
        appendLine()
        appendLine(
            "- **Komponen:** ${m.activities.size} Activity, ${m.services.size} Service, " +
                "${m.receivers.size} Receiver, ${m.providers.size} Provider"
        )
        appendLine("- **Izin (`uses-permission`, ${m.permissions.size}):**")
        if (m.permissions.isEmpty()) {
            appendLine("  - (tidak ada izin yang dideklarasikan)")
        } else {
            for (p in m.permissions) {
                appendLine("  - `$p`")
            }
        }
        if (m.activities.isNotEmpty()) {
            appendLine("- **Activities (maks. 20):**")
            for (act in m.activities.take(20)) {
                appendLine("  - `$act`")
            }
            if (m.activities.size > 20) {
                appendLine("  - ... dan ${m.activities.size - 20} lainnya")
            }
        }
        appendLine()

        val totalAssets = report.splits.sumOf { it.assetEntryCount }
        val sampleAssets = report.splits.flatMap { it.sampleAssetPaths }.distinct().take(15)
        appendLine("## 10. Aset & Status Runtime Asa Forge")
        appendLine()
        appendLine("- **Total File `assets/`:** $totalAssets")
        if (sampleAssets.isNotEmpty()) {
            appendLine("- **Contoh Aset:** ${sampleAssets.joinToString(", ") { "`$it`" }}")
        }
        appendLine("- **Runtime Config Asa Forge di APK:** `${report.hasAsaRuntimeConfig}`")
        appendLine(
            "- **Modul Terpasang di APK:** " +
                if (report.deployedModuleIds.isEmpty()) "(tidak ada)"
                else report.deployedModuleIds.joinToString(", ") { id ->
                    val vc = report.deployedModuleVersions[id]
                    if (vc != null && vc > 0) "`$id` (vc$vc)" else "`$id`"
                }
        )
        if (matchedModuleSummaries.isNotEmpty()) {
            appendLine("- **Modul `.afmod` di Library Lokal:**")
            for (line in matchedModuleSummaries) {
                appendLine("  - $line")
            }
        }
        report.patchManifest?.let { pm ->
            appendLine()
            appendLine("### Patch Manifest, Verifikasi Tanda Tangan & Integritas Hash")
            appendLine()
            appendLine("- **Patch Manifest Schema:** `v${pm.schemaVersion}` (dibuat `${pm.patchedAtUtc}`)")
            appendLine("- **Validasi Packager:** 16 KB ELF=`${pm.elf16KbVerified}`, DEX 4B Aligned=`${pm.dexAligned4B}`, Host Collision Check=`${pm.hostCollisionChecked}`")
            appendLine("- **Konfigurasi Diagnostik:** `${pm.hasDiagnosticsConfig}`")
            appendLine("- **Verifikasi Tanda Tangan Baseline:** `${pm.baselineSignatureVerified}` (`${pm.baselineSignerSha256 ?: "n/a"}`)")
            if (pm.moduleSignatures.isNotEmpty()) {
                appendLine("- **Verifikasi Ed25519 Modul:**")
                for (ms in pm.moduleSignatures) {
                    appendLine("  - `${ms.moduleId}` v${ms.version} (vc${ms.versionCode}) — `${ms.publisherTrustLevel}` (`${ms.publisherKeySha256.take(23)}...`)")
                }
            }
            if (pm.addedEntries.isNotEmpty()) {
                appendLine("- **File Ditambahkan oleh `.afmod` (${pm.addedEntries.size}):**")
                for (add in pm.addedEntries) {
                    appendLine("  - `[${add.targetApk}]` `${add.destinationPath}` (${formatBytes(add.sizeBytes)})")
                }
            }
            if (pm.replacedEntries.isNotEmpty()) {
                appendLine("- **File Diganti oleh `.afmod` (${pm.replacedEntries.size}):**")
                for (rep in pm.replacedEntries) {
                    appendLine("  - `[${rep.targetApk}]` `${rep.destinationPath}` (${formatBytes(rep.sizeBytes)})")
                }
            }
            if (pm.removedEntries.isNotEmpty()) {
                appendLine("- **File Dihapus oleh `.afmod` (${pm.removedEntries.size}):**")
                for (rem in pm.removedEntries) {
                    appendLine("  - `$rem`")
                }
            }
            report.payloadHashVerification?.let { hv ->
                val statusStr = if (hv.allMatched) "INTEGRITY_OK" else "INTEGRITY_MISMATCH"
                appendLine("- **Pemeriksaan Integritas Hash (SHA-256):** `$statusStr` (${hv.matchedCount}/${hv.totalChecked} file cocok)")
                if (hv.missingEntries.isNotEmpty()) {
                    appendLine("  - Hilang: ${hv.missingEntries.joinToString(", ") { "`$it`" }}")
                }
                if (hv.mismatchedEntries.isNotEmpty()) {
                    appendLine("  - Tidak Cocok: ${hv.mismatchedEntries.joinToString(", ") { "`$it`" }}")
                }
            }
        }
    }

    private fun formatPlainText(
        displayName: String,
        report: ApkInspectionReport,
        evaluation: TargetEvaluationReport?,
        matchedModuleSummaries: List<String>,
        exportedAtUtc: String
    ): String = buildString {
        val m = report.manifest
        val s = report.signing
        appendLine("============================================================")
        appendLine("LAPORAN INSPEKSI APK: $displayName")
        appendLine("Dibuat : $exportedAtUtc")
        appendLine("Tool   : Asa Forge APK Inspector")
        appendLine("============================================================")
        appendLine()

        appendLine("[1] RINGKASAN APLIKASI")
        appendLine("  Nama                : $displayName")
        appendLine("  Package             : ${m.packageName}")
        appendLine("  Versi               : ${m.versionName.ifBlank { "n/a" }} (versionCode=${m.versionCode})")
        appendLine("  SDK                 : minSdk=${m.minSdk ?: "?"}, targetSdk=${m.targetSdk ?: "?"}")
        appendLine("  Application Class   : ${m.applicationClassName ?: "(default)"}")
        appendLine("  AppComponentFactory : ${m.appComponentFactory ?: "(none)"}")
        appendLine("  Debuggable          : ${m.debuggable}")
        appendLine("  extractNativeLibs   : ${m.extractNativeLibs?.toString() ?: "(default)"}")
        appendLine("  ABI                 : ${report.allAbis.sorted().joinToString(", ").ifEmpty { "noarch" }}")
        appendLine("  Engine / Stack      : ${report.detectedEngines.joinToString(", ").ifEmpty { "Android JVM/DEX" }}")
        appendLine("  Total Ukuran        : ${formatBytes(report.totalSizeBytes)} (${report.splits.size} APK)")
        appendLine()

        if (evaluation != null) {
            appendLine("[2] EVALUASI ASAGUARD (4 SUMBU)")
            appendLine("  Status              : ${evaluation.status.name} (${evaluation.status.labelId})")
            appendLine("  Dapat Dipatch       : ${evaluation.canPatch}")
            appendLine("  Kebijakan           : ${evaluation.policy.decision.name}")
            val authTxt = if (
                evaluation.authorization.status == AuthorizationStatus.AUTHORIZED &&
                evaluation.authorization.basis != null &&
                evaluation.authorization.basis != AuthorizationBasis.UNVERIFIED_THIRD_PARTY
            ) evaluation.authorization.basis!!.name else "-"
            appendLine("  Otorisasi           : $authTxt")
            appendLine("  Teknis              : ${evaluation.technical.status.name} (runtimeTested=${evaluation.technical.runtimeTested})")
            appendLine("  Alasan              : ${evaluation.primaryReason}")
            for (sig in evaluation.protectionIndications) {
                appendLine("  Indikasi [Non-Blok] : ${sig.code} (${sig.stage.name}) - ${sig.summary}")
            }
            for (sig in evaluation.verifiedBarriers) {
                appendLine("  Penghalang          : ${sig.code} (${sig.stage.name}) - ${sig.summary}")
            }
            appendLine()
        }

        report.moddingPotential?.let { mp ->
            appendLine("[3] ANALISIS POTENSI MOD (STATIS • READ-ONLY)")
            appendLine("  Catatan             : ${mp.staticDisclaimer}")
            appendLine("  Verifikasi Runtime  : ${mp.runtimeVerified} (tanpa modifikasi APK)")
            appendLine("  Izin INTERNET       : ${mp.hasInternetPermission} | Stack Jaringan: ${mp.networkStackDetected}")
            appendLine("  Kandidat Ditemukan  : ${mp.candidates.size} kategori")
            if (mp.candidates.isEmpty()) {
                appendLine("  (tidak ada kandidat gameplay lokal terdeteksi secara statis)")
            } else {
                for (c in mp.candidates) {
                    appendLine("  * ${c.category.label}")
                    appendLine("    Jalur Didukung    : ${c.supportedPathFeasibility}")
                    appendLine("    Kesulitan/Risiko  : Kesulitan=${c.difficulty.label} | Risiko Crash=${c.crashRisk.label} | Keyakinan=${c.confidence.label}")
                    appendLine("    Status Lokalitas  : ${c.localityStatus.label}")
                    appendLine("    Catatan           : ${c.notes}")
                    appendLine("    Bukti             :")
                    for (ev in c.evidence) {
                        appendLine("      - $ev")
                    }
                }
            }
            appendLine("  Sistem Terpisah (Pembelian, Autentikasi, Monetisasi & Proteksi Integritas):")
            if (mp.excludedSystems.isEmpty()) {
                appendLine("    (tidak terdeteksi secara statis)")
            } else {
                for (ex in mp.excludedSystems) {
                    appendLine("    * ${ex.category.label}: ${ex.separationNote}")
                    for (ev in ex.evidence) {
                        appendLine("      - $ev")
                    }
                }
            }
            appendLine()
        }

        report.moddingSurface?.let { ms ->
            appendLine("[4] PERMUKAAN MOD & STRUKTUR CLASS APLIKASI (GENERIC)")
            appendLine("  Namespace           : ${ms.appNamespacePrefix.ifEmpty { m.packageName }}")
            appendLine("  Keterbacaan DEX     : ${ms.readabilityStatus}")
            appendLine("  Class Aplikasi      : ${ms.appOwnedClassCount} total (${ms.readableClassCount} readable, ${ms.obfuscatedClassCount} pendek/obfuscated)")
            if (ms.subpackageCounts.isNotEmpty()) {
                appendLine("  Subpackage:")
                for (sp in ms.subpackageCounts) {
                    appendLine("    * ${sp.packagePrefix} (${sp.classCount} class)")
                }
            }
            if (ms.notableClasses.isNotEmpty()) {
                appendLine("  Class Utama & Simbol (Field / Method):")
                for (cls in ms.notableClasses) {
                    appendLine("    - ${cls.className} [${cls.subpackage}]")
                    if (cls.fieldNames.isNotEmpty()) {
                        appendLine("      Fields  : ${cls.fieldNames.joinToString(", ")}")
                    }
                    if (cls.methodNames.isNotEmpty()) {
                        appendLine("      Methods : ${cls.methodNames.joinToString(", ")}")
                    }
                }
            }
            if (ms.assetExtensionCounts.isNotEmpty()) {
                appendLine("  Ekstensi assets/    : ${ms.assetExtensionCounts.entries.joinToString(", ") { "${it.key}(${it.value})" }}")
            }
            if (ms.notableConfigAssets.isNotEmpty()) {
                appendLine("  Aset Konfig/Skrip   :")
                for (a in ms.notableConfigAssets) {
                    appendLine("    - $a")
                }
            }
            appendLine()
        }

        appendLine("[5] SPLIT APK & INTEGRITAS")
        for (sp in report.splits) {
            val typeLbl = if (sp.isBase) "Base" else (sp.splitName ?: "Split")
            appendLine("  - ${sp.fileName} [$typeLbl] | ${formatBytes(sp.sizeBytes)} | DEX=${sp.dexEntries.size} | .so=${sp.nativeLibs.size}")
            appendLine("    SHA-256: ${sp.sha256}")
        }
        appendLine()

        appendLine("[6] SERTIFIKAT & VERIFIKASI TANDA TANGAN DIGITAL")
        appendLine("  Terverifikasi       : ${s.verified} (v1=${s.v1Scheme}, v2=${s.v2Scheme}, v3=${s.v3Scheme})")
        appendLine("  Subject DN          : ${s.signerSubjectDn ?: "n/a"}")
        if (!s.signerIssuerDn.isNullOrBlank()) {
            appendLine("  Issuer DN           : ${s.signerIssuerDn}")
        }
        if (!s.certSerialHex.isNullOrBlank()) {
            appendLine("  Serial (Hex)        : ${s.certSerialHex}")
        }
        if (!s.certNotBeforeUtc.isNullOrBlank() || !s.certNotAfterUtc.isNullOrBlank()) {
            appendLine("  Masa Berlaku        : ${s.certNotBeforeUtc ?: "?"} s/d ${s.certNotAfterUtc ?: "?"}")
        }
        if (!s.publicKeyAlgorithm.isNullOrBlank() || !s.signatureAlgorithm.isNullOrBlank()) {
            appendLine("  Algoritma           : ${s.publicKeyAlgorithm ?: "?"} / ${s.signatureAlgorithm ?: "?"}")
        }
        appendLine("  Signer SHA-256      : ${s.signerCertSha256 ?: "n/a"}")
        if (s.errors.isNotEmpty()) {
            appendLine("  Error               : ${s.errors.joinToString("; ")}")
        }
        appendLine()

        val allNativeInfos = report.splits.flatMap { it.nativeLibInfos }
        appendLine("[7] NATIVE LIBRARIES & 16 KB ALIGNMENT (${allNativeInfos.size})")
        if (allNativeInfos.isEmpty()) {
            appendLine("  (tidak ada native library .so)")
        } else {
            for (lib in allNativeInfos) {
                val alignStr = when (lib.elfLoad16KbAligned) {
                    true -> "16KB=OK"
                    false -> "16KB=NO"
                    null -> if (lib.elf64) "16KB=n/a" else "32-bit"
                }
                val sigPart = if (lib.signatureCheckHints.isEmpty()) "" else " | SIGN_CHECK_HINT=[${lib.signatureCheckHints.joinToString("; ")}]"
                appendLine(
                    "  - ${lib.path} | ${formatBytes(lib.sizeBytes)} | " +
                        "${if (lib.compressed) "Compressed" else "Stored"} | $alignStr$sigPart"
                )
            }
        }
        appendLine()

        appendLine("[8] RINGKASAN DEX & PAKET UTAMA")
        if (report.dexSummaries.isEmpty()) {
            appendLine("  (tidak ada file DEX)")
        } else {
            for (d in report.dexSummaries) {
                appendLine(
                    "  - ${d.splitFileName}:${d.entryName} (DEX ${d.dexVersion}) | " +
                        "${formatBytes(d.sizeBytes)} | classes=${d.classDefCount}, methods=${d.methodIdCount}, strings=${d.stringIdCount}"
                )
            }
            if (report.topDexPackages.isNotEmpty()) {
                appendLine("  Paket DEX terbanyak:")
                for (pkg in report.topDexPackages) {
                    appendLine("    * ${pkg.packagePrefix} (${pkg.classCount} class)")
                }
            }
        }
        appendLine()

        appendLine("[9] MANIFEST: IZIN & KOMPONEN")
        appendLine(
            "  Komponen            : ${m.activities.size} Activity, ${m.services.size} Service, " +
                "${m.receivers.size} Receiver, ${m.providers.size} Provider"
        )
        appendLine("  Izin (${m.permissions.size}):")
        if (m.permissions.isEmpty()) {
            appendLine("    (tidak ada)")
        } else {
            for (p in m.permissions) {
                appendLine("    - $p")
            }
        }
        if (m.activities.isNotEmpty()) {
            appendLine("  Activities (maks. 20):")
            for (act in m.activities.take(20)) {
                appendLine("    - $act")
            }
            if (m.activities.size > 20) {
                appendLine("    ... dan ${m.activities.size - 20} lainnya")
            }
        }
        appendLine()

        val totalAssets = report.splits.sumOf { it.assetEntryCount }
        appendLine("[10] ASET & RUNTIME ASA FORGE")
        appendLine("  Total File assets/  : $totalAssets")
        appendLine("  Runtime Config      : ${report.hasAsaRuntimeConfig}")
        appendLine("  Modul di APK        : ${report.deployedModuleIds.joinToString(", ").ifEmpty { "(tidak ada)" }}")
        if (matchedModuleSummaries.isNotEmpty()) {
            appendLine("  Modul di Library:")
            for (line in matchedModuleSummaries) {
                appendLine("    - $line")
            }
        }
        report.patchManifest?.let { pm ->
            appendLine("  Patch Manifest      : schema v${pm.schemaVersion} (${pm.patchedAtUtc})")
            appendLine("  Validasi Packager   : 16KB=${pm.elf16KbVerified}, DEX4B=${pm.dexAligned4B}, CollisionCheck=${pm.hostCollisionChecked}")
            appendLine("  Konfig Diagnostik   : ${pm.hasDiagnosticsConfig}")
            appendLine("  Tanda Tangan Base   : verified=${pm.baselineSignatureVerified} (${pm.baselineSignerSha256 ?: "n/a"})")
            for (ms in pm.moduleSignatures) {
                appendLine("  Tanda Tangan Modul  : ${ms.moduleId} v${ms.version} (vc${ms.versionCode}) [${ms.publisherTrustLevel}]")
            }
            if (pm.addedEntries.isNotEmpty()) {
                appendLine("  File Ditambahkan    : ${pm.addedEntries.joinToString(", ") { "${it.targetApk}::${it.destinationPath}" }}")
            }
            if (pm.replacedEntries.isNotEmpty()) {
                appendLine("  File Diganti        : ${pm.replacedEntries.joinToString(", ") { "${it.targetApk}::${it.destinationPath}" }}")
            }
            if (pm.removedEntries.isNotEmpty()) {
                appendLine("  File Dihapus (.afmod): ${pm.removedEntries.joinToString(", ")}")
            }
            report.payloadHashVerification?.let { hv ->
                val statusStr = if (hv.allMatched) "INTEGRITY_OK" else "INTEGRITY_MISMATCH"
                appendLine("  Integritas Hash     : $statusStr (${hv.matchedCount}/${hv.totalChecked} cocok)")
                if (hv.missingEntries.isNotEmpty()) {
                    appendLine("    Hilang            : ${hv.missingEntries.joinToString(", ")}")
                }
                if (hv.mismatchedEntries.isNotEmpty()) {
                    appendLine("    Tidak Cocok       : ${hv.mismatchedEntries.joinToString(", ")}")
                }
            }
        }
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        return String.format(Locale.US, "%.2f MB", mb)
    }

    private fun escMd(s: String): String = s.replace("|", "\\|")
}
