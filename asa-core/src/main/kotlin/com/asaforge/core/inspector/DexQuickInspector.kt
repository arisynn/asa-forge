/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.DexFileSummary
import com.asaforge.core.model.DexPackageCount
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Lightweight read-only DEX metadata & ELF 16 KB page-alignment inspector.
 * Reads standard Android DEX header / class_defs descriptors and ELF64 PT_LOAD p_align.
 */
object DexQuickInspector {

    data class DexParseResult(
        val summary: DexFileSummary,
        val packageCounts: Map<String, Int>
    )

    /**
     * Checks ELF header & PT_LOAD p_align from the first bytes of a native .so file.
     * Returns Pair(isElf64, is16KbAlignedOrNull).
     */
    fun inspectElf16KbAlignment(stream: InputStream): Pair<Boolean, Boolean?> {
        val header = readUpTo(stream, 8192)
        if (header.size < 64) return false to null
        if (header[0] != 0x7F.toByte() || header[1] != 'E'.code.toByte() ||
            header[2] != 'L'.code.toByte() || header[3] != 'F'.code.toByte()
        ) {
            return false to null
        }
        val elfClass = header[4].toInt() and 0xFF
        val elfData = header[5].toInt() and 0xFF
        if (elfClass != 2 || elfData != 1) {
            // ELF32 or non-little-endian: 16 KB page alignment check targets 64-bit ARM64/x86_64 ELF64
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
     * Parses DEX header and extracts class-count per top-level package prefix (depth <= 3).
     */
    fun inspectDex(
        splitFileName: String,
        entryName: String,
        dexBytes: ByteArray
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
        val methodIdsSize = buf.getInt(88)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)

        val pkgCounts = HashMap<String, Int>()
        if (classDefsSize > 0 && classDefsOff > 0 && typeIdsOff > 0 && stringIdsOff > 0 &&
            classDefsOff + classDefsSize.toLong() * 32L <= dexBytes.size
        ) {
            for (i in 0 until classDefsSize) {
                val classIdx = buf.getInt(classDefsOff + i * 32)
                if (classIdx < 0 || classIdx >= typeIdsSize) continue
                val descStrIdx = buf.getInt(typeIdsOff + classIdx * 4)
                val desc = readDexString(dexBytes, buf, stringIdsOff, stringIdsSize, descStrIdx) ?: continue
                if (desc.startsWith("L") && desc.endsWith(";")) {
                    val internal = desc.substring(1, desc.length - 1)
                    val slashIdx = internal.lastIndexOf('/')
                    val pkg = if (slashIdx > 0) {
                        val segments = internal.substring(0, slashIdx).split('/')
                        segments.take(3).joinToString(".")
                    } else {
                        "(default)"
                    }
                    pkgCounts[pkg] = (pkgCounts[pkg] ?: 0) + 1
                }
            }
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
            packageCounts = pkgCounts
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
        // Skip ULEB128 utf16_size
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
