/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.AppClassSurface
import com.asaforge.core.model.DexFileSummary
import com.asaforge.core.model.DexPackageCount
import com.asaforge.core.model.ModdingSurfaceSummary
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Generic, zero-hardcode read-only DEX metadata, modding-surface discovery & ELF 16 KB alignment inspector.
 * Reads standard Android DEX header tables (class_defs, field_ids, method_ids) and ELF64 PT_LOAD p_align.
 */
object DexQuickInspector {

    private val BROAD_VENDOR_PREFIXES = setOf(
        "com.google", "com.android", "org.apache", "org.chromium", "io.flutter", "com.facebook"
    )
    private val SKIPPED_METHOD_NAMES = setOf(
        "<init>", "<clinit>", "toString", "hashCode", "equals", "clone", "finalize", "values", "valueOf"
    )

    data class DexParseResult(
        val summary: DexFileSummary,
        val packageCounts: Map<String, Int>,
        val appOwnedClassCount: Int,
        val readableClassCount: Int,
        val obfuscatedClassCount: Int,
        val appSubpackageCounts: Map<String, Int>,
        val appClasses: List<AppClassSurface>
    )

    fun resolveAppNamespacePrefix(packageName: String): String {
        val clean = packageName.trim()
        if (clean.isEmpty()) return ""
        val parts = clean.split('.')
        if (parts.size < 2) return clean
        val twoSeg = "${parts[0]}.${parts[1]}"
        return if (twoSeg in BROAD_VENDOR_PREFIXES) clean else twoSeg
    }

    data class ElfInspectionResult(
        val elf64: Boolean,
        val aligned16Kb: Boolean?,
        val signatureCheckHints: List<String> = emptyList()
    )

    private val NATIVE_SIGNATURE_CHECK_MARKERS: List<Pair<String, String>> = listOf(
        "android/content/pm/Signature" to "Android Signature API (android/content/pm/Signature)",
        "android/content/pm/SigningInfo" to "Android SigningInfo API (android/content/pm/SigningInfo)",
        "getApkContentsSigners" to "Android Signer API (getApkContentsSigners)",
        "GET_SIGNING_CERTIFICATES" to "PackageManager Flag (GET_SIGNING_CERTIFICATES)",
        "hasSigningCertificate" to "PackageManager API (hasSigningCertificate)",
        "META-INF/CERT.RSA" to "APK Certificate File Check (META-INF/CERT.RSA)",
        "META-INF/CERT.DSA" to "APK Certificate File Check (META-INF/CERT.DSA)",
        "META-INF/CERT.EC" to "APK Certificate File Check (META-INF/CERT.EC)",
        "APK Sig Block 42" to "APK Signature Scheme v2/v3 Block Check",
        "CheckSignatureIntegrity" to "Simbol Verifikasi Tanda Tangan Native (CheckSignatureIntegrity)",
        "checkSignatureIntegrity" to "Simbol Verifikasi Tanda Tangan Native (checkSignatureIntegrity)",
        "verifyApkSignature" to "Simbol Verifikasi Tanda Tangan Native (verifyApkSignature)",
        "checkApkSignature" to "Simbol Verifikasi Tanda Tangan Native (checkApkSignature)"
    )

    /**
     * Checks ELF header & PT_LOAD p_align from the first bytes of a native .so file.
     * Returns Pair(isElf64, is16KbAlignedOrNull).
     */
    fun inspectElf16KbAlignment(stream: InputStream): Pair<Boolean, Boolean?> {
        val header = readUpTo(stream, 8192)
        return parseElfHeaderAlignment(header)
    }

    /**
     * Read-only streaming inspection of a native .so library:
     * 1. ELF64 PT_LOAD 16 KB alignment check.
     * 2. Generic static detection of built-in Android APK signature-verification API/certificate references.
     * Emits high-level categorical hints only (zero binary offsets, zero modifications).
     */
    fun inspectElfNativeLibrary(stream: InputStream, maxScanBytes: Long = 48L * 1024L * 1024L): ElfInspectionResult {
        val buf = ByteArray(64 * 1024)
        val overlap = 64
        var totalRead = 0L
        var headerParsed = false
        var elf64 = false
        var aligned16Kb: Boolean? = null
        var isElf = false
        var carry = ByteArray(0)
        val foundHints = LinkedHashSet<String>()
        val headerAcc = java.io.ByteArrayOutputStream()

        while (totalRead < maxScanBytes) {
            val n = stream.read(buf)
            if (n <= 0) break
            totalRead += n

            if (!headerParsed) {
                val need = minOf(n, 8192 - headerAcc.size())
                if (need > 0) headerAcc.write(buf, 0, need)
                if (headerAcc.size() >= 64) {
                    val hdr = headerAcc.toByteArray()
                    isElf = hdr[0] == 0x7F.toByte() && hdr[1] == 'E'.code.toByte() &&
                        hdr[2] == 'L'.code.toByte() && hdr[3] == 'F'.code.toByte()
                    if (headerAcc.size() >= 8192 || !isElf) {
                        val (e64, a16) = parseElfHeaderAlignment(hdr)
                        elf64 = e64
                        aligned16Kb = a16
                        headerParsed = true
                        if (!isElf) return ElfInspectionResult(false, null, emptyList())
                    }
                }
            }

            if (isElf || !headerParsed) {
                val combined = if (carry.isEmpty()) {
                    String(buf, 0, n, StandardCharsets.ISO_8859_1)
                } else {
                    val merged = ByteArray(carry.size + n)
                    System.arraycopy(carry, 0, merged, 0, carry.size)
                    System.arraycopy(buf, 0, merged, carry.size, n)
                    String(merged, StandardCharsets.ISO_8859_1)
                }
                for ((needle, label) in NATIVE_SIGNATURE_CHECK_MARKERS) {
                    if (label !in foundHints && combined.indexOf(needle) >= 0) {
                        foundHints += label
                    }
                }
                val keep = minOf(overlap, n)
                carry = ByteArray(keep)
                System.arraycopy(buf, n - keep, carry, 0, keep)
            }
        }

        if (!headerParsed && headerAcc.size() >= 64) {
            val hdr = headerAcc.toByteArray()
            isElf = hdr[0] == 0x7F.toByte() && hdr[1] == 'E'.code.toByte() &&
                hdr[2] == 'L'.code.toByte() && hdr[3] == 'F'.code.toByte()
            val (e64, a16) = parseElfHeaderAlignment(hdr)
            elf64 = e64
            aligned16Kb = a16
        }

        return ElfInspectionResult(
            elf64 = elf64,
            aligned16Kb = aligned16Kb,
            signatureCheckHints = if (isElf) foundHints.toList() else emptyList()
        )
    }

    private fun parseElfHeaderAlignment(header: ByteArray): Pair<Boolean, Boolean?> {
        if (header.size < 64) return false to null
        if (header[0] != 0x7F.toByte() || header[1] != 'E'.code.toByte() ||
            header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte()
        ) {
            return false to null
        }
        val elfClass = header[4].toInt() and 0xFF
        val elfData = header[5].toInt() and 0xFF
        if (elfClass != 2 || elfData != 1) {
            return false to null
        }

        val buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
        val ePhoff = buf.getLong(32).toInt()
        val ePhentsize = buf.getShort(54).toInt() and 0xFFFF
        val ePhnum = buf.getShort(56).toInt() and 0xFFFF
        if (ePhoff < 0 || ePhentsize < 56 || ePhnum <= 0) return true to null

        var foundLoad = false
        var allAligned = true
        for (i in 0 until ePhnum) {
            val off = ePhoff + i * ePhentsize
            if (off + 56 > header.size) break
            val pType = buf.getInt(off)
            if (pType == 1) { // PT_LOAD
                foundLoad = true
                val pAlign = buf.getLong(off + 48)
                if (pAlign < 16384L || (pAlign % 16384L) != 0L) {
                    allAligned = false
                }
            }
        }
        return true to (if (foundLoad) allAligned else null)
    }

    /**
     * Parses DEX header, top-level package distribution, and generic app-owned class/field/method surface.
     */
    fun inspectDex(
        splitFileName: String,
        entryName: String,
        dexBytes: ByteArray,
        appPackageName: String = ""
    ): DexParseResult? {
        if (dexBytes.size < 112) return null
        if (dexBytes[0] != 'd'.code.toByte() || dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() || dexBytes[3] != '\n'.code.toByte()
        ) {
            return null
        }
        val version = String(dexBytes, 4, 3, StandardCharsets.US_ASCII)
        val buf = ByteBuffer.wrap(dexBytes).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val fieldIdsSize = buf.getInt(80)
        val fieldIdsOff = buf.getInt(84)
        val methodIdsSize = buf.getInt(88)
        val methodIdsOff = buf.getInt(92)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        val nsPrefix = resolveAppNamespacePrefix(appPackageName)
        val pkgCounts = HashMap<String, Int>()
        val appSubpkgCounts = HashMap<String, Int>()
        var appOwnedCount = 0
        var readableCount = 0
        var obfuscatedCount = 0

        // Map typeIdx -> (fullClassName, subpackage) ONLY for app-owned non-generated classes
        val appTypeInfo = HashMap<Int, Pair<String, String>>()

        if (classDefsSize > 0 && classDefsOff > 0 && typeIdsOff > 0 && stringIdsOff > 0 &&
            classDefsOff + classDefsSize.toLong() * 32L <= dexBytes.size
        ) {
            for (i in 0 until classDefsSize) {
                val classIdx = buf.getInt(classDefsOff + i * 32)
                if (classIdx < 0 || classIdx >= typeIdsSize) continue
                val descStrIdx = buf.getInt(typeIdsOff + classIdx * 4)
                val desc = readDexString(dexBytes, buf, stringIdsOff, stringIdsSize, descStrIdx) ?: continue
                if (!desc.startsWith("L") || !desc.endsWith(";")) continue

                val internal = desc.substring(1, desc.length - 1)
                val dotted = internal.replace('/', '.')
                val lastDot = dotted.lastIndexOf('.')
                val pkgFull = if (lastDot > 0) dotted.substring(0, lastDot) else "(default)"
                val simpleName = if (lastDot > 0) dotted.substring(lastDot + 1) else dotted
                val topPkg = if (lastDot > 0) pkgFull.split('.').take(3).joinToString(".") else "(default)"
                pkgCounts[topPkg] = (pkgCounts[topPkg] ?: 0) + 1

                val isAppOwned = nsPrefix.isNotEmpty() &&
                    (dotted == nsPrefix || dotted.startsWith("$nsPrefix.") ||
                        (appPackageName.isNotEmpty() && dotted.startsWith("$appPackageName.")))
                if (isAppOwned && !isGeneratedOrAnonymousClass(simpleName)) {
                    appOwnedCount++
                    if (isLikelyObfuscatedName(simpleName)) {
                        obfuscatedCount++
                    } else {
                        readableCount++
                    }
                    val subpkg = extractSubpackage(pkgFull, appPackageName, nsPrefix)
                    appSubpkgCounts[subpkg] = (appSubpkgCounts[subpkg] ?: 0) + 1
                    appTypeInfo[classIdx] = dotted to subpkg
                }
            }
        }

        // Collect readable field names & method names belonging to app-owned classes directly from DEX ID tables
        val fieldsByType = HashMap<Int, LinkedHashSet<String>>()
        if (appTypeInfo.isNotEmpty() && fieldIdsSize > 0 && fieldIdsOff > 0 &&
            fieldIdsOff + fieldIdsSize.toLong() * 8L <= dexBytes.size
        ) {
            for (i in 0 until fieldIdsSize) {
                val off = fieldIdsOff + i * 8
                val classIdx = buf.getShort(off).toInt() and 0xFFFF
                if (classIdx !in appTypeInfo) continue
                val nameIdx = buf.getInt(off + 4)
                val fname = readDexString(dexBytes, buf, stringIdsOff, stringIdsSize, nameIdx) ?: continue
                if (isUsefulMemberName(fname)) {
                    val set = fieldsByType.getOrPut(classIdx) { LinkedHashSet() }
                    if (set.size < 14) set += fname
                }
            }
        }

        val methodsByType = HashMap<Int, LinkedHashSet<String>>()
        if (appTypeInfo.isNotEmpty() && methodIdsSize > 0 && methodIdsOff > 0 &&
            methodIdsOff + methodIdsSize.toLong() * 8L <= dexBytes.size
        ) {
            for (i in 0 until methodIdsSize) {
                val off = methodIdsOff + i * 8
                val classIdx = buf.getShort(off).toInt() and 0xFFFF
                if (classIdx !in appTypeInfo) continue
                val nameIdx = buf.getInt(off + 4)
                val mname = readDexString(dexBytes, buf, stringIdsOff, stringIdsSize, nameIdx) ?: continue
                if (isUsefulMemberName(mname)) {
                    val set = methodsByType.getOrPut(classIdx) { LinkedHashSet() }
                    if (set.size < 14) set += mname
                }
            }
        }

        val appClasses = appTypeInfo.entries.mapNotNull { (typeIdx, pair) ->
            val fields = fieldsByType[typeIdx]?.toList().orEmpty()
            val methods = methodsByType[typeIdx]?.toList().orEmpty()
            if (fields.isEmpty() && methods.isEmpty()) return@mapNotNull null
            AppClassSurface(
                className = pair.first,
                subpackage = pair.second,
                fieldNames = fields,
                methodNames = methods
            )
        }

        return DexParseResult(
            summary = DexFileSummary(
                splitFileName = splitFileName,
                entryName = entryName,
                sizeBytes = dexBytes.size.toLong(),
                dexVersion = version,
                classDefCount = classDefsSize,
                methodIdCount = methodIdsSize,
                stringIdCount = stringIdsSize
            ),
            packageCounts = pkgCounts,
            appOwnedClassCount = appOwnedCount,
            readableClassCount = readableCount,
            obfuscatedClassCount = obfuscatedCount,
            appSubpackageCounts = appSubpkgCounts,
            appClasses = appClasses
        )
    }

    fun buildModdingSurface(
        appPackageName: String,
        dexResults: List<DexParseResult>,
        assetExtensionCounts: Map<String, Int>,
        notableConfigAssets: List<String>
    ): ModdingSurfaceSummary {
        val nsPrefix = resolveAppNamespacePrefix(appPackageName)
        val totalOwned = dexResults.sumOf { it.appOwnedClassCount }
        val totalReadable = dexResults.sumOf { it.readableClassCount }
        val totalObfuscated = dexResults.sumOf { it.obfuscatedClassCount }

        val readability = when {
            totalOwned == 0 -> "Tidak ada class DEX khusus package aplikasi (kemungkinan native/engine)"
            totalOwned < 15 -> "Permukaan JVM minimal ($totalOwned class; ${totalReadable * 100 / totalOwned}% readable — logika utama kemungkinan di binary native/engine)"
            totalReadable * 100 / totalOwned >= 80 -> "Readable / Unobfuscated (${totalReadable * 100 / totalOwned}%)"
            totalReadable * 100 / totalOwned >= 35 -> "Sebagian Ter-obfuscate (${totalReadable * 100 / totalOwned}% readable)"
            else -> "Ter-obfuscate R8/ProGuard (${totalReadable * 100 / totalOwned}% readable)"
        }

        val subpkgCounts = mergeTopPackages(dexResults.map { it.appSubpackageCounts }, limit = 20)

        // Merge duplicate classes across multidex and rank by richness of readable fields + methods
        val byClass = LinkedHashMap<String, AppClassSurface>()
        for (res in dexResults) {
            for (c in res.appClasses) {
                val prev = byClass[c.className]
                if (prev == null) {
                    byClass[c.className] = c
                } else {
                    byClass[c.className] = prev.copy(
                        fieldNames = (prev.fieldNames + c.fieldNames).distinct().take(14),
                        methodNames = (prev.methodNames + c.methodNames).distinct().take(14)
                    )
                }
            }
        }
        val rankedClasses = byClass.values
            .sortedWith(
                compareByDescending<AppClassSurface> { it.fieldNames.size * 2 + it.methodNames.size }
                    .thenBy { it.subpackage }
                    .thenBy { it.className }
            )
            .take(60)

        val sortedExt = assetExtensionCounts.entries
            .sortedByDescending { it.value }
            .take(15)
            .associate { it.key to it.value }

        return ModdingSurfaceSummary(
            appNamespacePrefix = nsPrefix,
            appOwnedClassCount = totalOwned,
            readableClassCount = totalReadable,
            obfuscatedClassCount = totalObfuscated,
            readabilityStatus = readability,
            subpackageCounts = subpkgCounts,
            notableClasses = rankedClasses,
            assetExtensionCounts = sortedExt,
            notableConfigAssets = notableConfigAssets.distinct().take(25)
        )
    }

    fun mergeTopPackages(allCounts: List<Map<String, Int>>, limit: Int = 15): List<DexPackageCount> {
        val merged = HashMap<String, Int>()
        for (m in allCounts) {
            for ((k, v) in m) {
                merged[k] = (merged[k] ?: 0) + v
            }
        }
        return merged.entries
            .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key })
            .take(limit)
            .map { DexPackageCount(it.key, it.value) }
    }

    private fun extractSubpackage(pkgFull: String, appPackageName: String, nsPrefix: String): String {
        val base = when {
            appPackageName.isNotEmpty() && pkgFull.startsWith("$appPackageName.") ->
                pkgFull.removePrefix("$appPackageName.")
            pkgFull == appPackageName -> "(root)"
            nsPrefix.isNotEmpty() && pkgFull.startsWith("$nsPrefix.") ->
                pkgFull.removePrefix("$nsPrefix.")
            pkgFull == nsPrefix -> "(root)"
            else -> pkgFull
        }
        return base.split('.').take(2).joinToString(".").ifEmpty { "(root)" }
    }

    private fun isGeneratedOrAnonymousClass(simpleName: String): Boolean {
        if (simpleName == "R" || simpleName.startsWith("R$") || simpleName == "BuildConfig") return true
        val dollar = simpleName.lastIndexOf('$')
        if (dollar >= 0) {
            val tail = simpleName.substring(dollar + 1)
            if (tail.isEmpty() || tail.all { it.isDigit() } || tail.startsWith("ExternalSynthetic")) return true
        }
        return false
    }

    private fun isLikelyObfuscatedName(simpleName: String): Boolean {
        val core = simpleName.substringAfterLast('$')
        if (core.length == 1) return true
        if (core.length == 2 && core.all { it.isLowerCase() || it.isDigit() }) return true
        return false
    }

    private fun isUsefulMemberName(name: String): Boolean {
        if (name.isEmpty() || name in SKIPPED_METHOD_NAMES) return false
        if (name.startsWith("access$") || name.startsWith("lambda$") || name.startsWith("$")) return false
        if (name.length == 1 && name[0].isLowerCase()) return false
        return true
    }

    private fun readDexString(
        bytes: ByteArray,
        buf: ByteBuffer,
        stringIdsOff: Int,
        stringIdsSize: Int,
        idx: Int
    ): String? {
        if (idx < 0 || idx >= stringIdsSize) return null
        val idPos = stringIdsOff + idx * 4
        if (idPos + 4 > bytes.size) return null
        var dataOff = buf.getInt(idPos)
        if (dataOff < 0 || dataOff >= bytes.size) return null
        var shift = 0
        while (dataOff < bytes.size && shift < 35) {
            val b = bytes[dataOff++].toInt() and 0xFF
            if ((b and 0x80) == 0) break
            shift += 7
        }
        val start = dataOff
        while (dataOff < bytes.size && bytes[dataOff] != 0.toByte()) {
            dataOff++
        }
        return String(bytes, start, dataOff - start, StandardCharsets.UTF_8)
    }

    private fun readUpTo(stream: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArray(maxBytes)
        var offset = 0
        while (offset < maxBytes) {
            val n = stream.read(out, offset, maxBytes - offset)
            if (n <= 0) break
            offset += n
        }
        return if (offset == maxBytes) out else out.copyOf(offset)
    }
}
