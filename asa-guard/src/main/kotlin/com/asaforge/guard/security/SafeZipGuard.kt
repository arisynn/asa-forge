/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.security

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream

class ZipSecurityException(message: String) : SecurityException(message)
class StrictJsonException(message: String) : IllegalArgumentException(message)

/**
 * Hardened ZIP reader preventing ZipSlip/path traversal, ZIP bombs (streaming byte & ratio caps),
 * and duplicate ZIP entry smuggling.
 */
object SafeZipGuard {
    const val DEFAULT_MAX_ENTRIES = 512
    const val DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES = 128L * 1024L * 1024L // 128 MB
    const val DEFAULT_MAX_COMPRESSION_RATIO = 100.0

    data class SafeZipEntry(
        val name: String,
        val bytes: ByteArray
    )

    fun readValidatedEntries(
        input: InputStream,
        allowedPrefixes: Set<String> = emptySet(),
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxTotalUncompressedBytes: Long = DEFAULT_MAX_TOTAL_UNCOMPRESSED_BYTES,
        maxCompressionRatio: Double = DEFAULT_MAX_COMPRESSION_RATIO
    ): Map<String, ByteArray> {
        val result = LinkedHashMap<String, ByteArray>()
        val seenLower = HashSet<String>()
        var entryCount = 0
        var totalUncompressed = 0L

        ZipInputStream(input).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                val rawName = entry.name
                validateEntryPath(rawName, allowedPrefixes)

                if (entry.isDirectory) {
                    zis.closeEntry()
                    continue
                }

                entryCount++
                if (entryCount > maxEntries) {
                    throw ZipSecurityException("ZIP entry count exceeded limit ($maxEntries).")
                }

                val lower = rawName.lowercase(Locale.ROOT)
                if (!seenLower.add(lower)) {
                    throw ZipSecurityException("Duplicate ZIP entry detected: '$rawName'.")
                }

                val out = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                var entryBytes = 0L
                while (true) {
                    val read = zis.read(buf)
                    if (read <= 0) break
                    entryBytes += read
                    totalUncompressed += read
                    if (totalUncompressed > maxTotalUncompressedBytes) {
                        throw ZipSecurityException(
                            "ZIP uncompressed total exceeded hard limit ($maxTotalUncompressedBytes bytes)."
                        )
                    }
                    out.write(buf, 0, read)
                }

                val compSize = entry.compressedSize
                if (compSize > 0L && entryBytes > 64L) {
                    val ratio = entryBytes.toDouble() / compSize.toDouble()
                    if (ratio > maxCompressionRatio) {
                        throw ZipSecurityException(
                            "ZIP bomb ratio exceeded on '$rawName' (ratio=${"%.1f".format(ratio)} > $maxCompressionRatio)."
                        )
                    }
                }

                result[rawName] = out.toByteArray()
                zis.closeEntry()
            }
        }
        return result
    }

    fun validateEntryPath(rawName: String, allowedPrefixes: Set<String>) {
        if (rawName.isBlank()) throw ZipSecurityException("Blank ZIP entry name.")
        if (rawName.contains('\u0000')) throw ZipSecurityException("Null byte in ZIP entry: '$rawName'.")
        if (rawName.startsWith("/") || rawName.startsWith("\\")) {
            throw ZipSecurityException("Absolute path disallowed in ZIP entry: '$rawName'.")
        }
        if (rawName.contains("\\")) {
            throw ZipSecurityException("Backslash path disallowed in ZIP entry: '$rawName'.")
        }
        val segments = rawName.split('/')
        if (segments.any { it == ".." || it == "." }) {
            throw ZipSecurityException("Path traversal segment disallowed in ZIP entry: '$rawName'.")
        }
        if (allowedPrefixes.isNotEmpty() && !rawName.endsWith("/")) {
            val matched = allowedPrefixes.any { prefix ->
                rawName == prefix || rawName.startsWith(prefix)
            }
            if (!matched) {
                throw ZipSecurityException("ZIP entry outside allowed whitelist: '$rawName'.")
            }
        }
    }
}

/**
 * Verifies ELF64 AArch64 shared libraries and Android 15/16 16 KB (0x4000) PT_LOAD alignment.
 */
object Elf16KbValidator {
    private const val EI_CLASS_64 = 2
    private const val EM_AARCH64 = 183
    private const val PT_LOAD = 1
    private const val MIN_PAGE_ALIGN = 0x4000L

    data class ElfValidationResult(
        val validArm64: Boolean,
        val aligned16Kb: Boolean,
        val minLoadAlign: Long,
        val error: String?
    )

    fun validate(elfBytes: ByteArray): ElfValidationResult {
        if (elfBytes.size < 64) {
            return ElfValidationResult(false, false, 0L, "ELF too small (${elfBytes.size} bytes).")
        }
        if (elfBytes[0] != 0x7F.toByte() ||
            elfBytes[1] != 'E'.code.toByte() ||
            elfBytes[2] != 'L'.code.toByte() ||
            elfBytes[3] != 'F'.code.toByte()
        ) {
            return ElfValidationResult(false, false, 0L, "Invalid ELF magic.")
        }
        val eiClass = elfBytes[4].toInt() and 0xFF
        if (eiClass != EI_CLASS_64) {
            return ElfValidationResult(false, false, 0L, "Expected ELF64 (class=2), found $eiClass.")
        }
        val buf = ByteBuffer.wrap(elfBytes).order(ByteOrder.LITTLE_ENDIAN)
        val eMachine = buf.getShort(18).toInt() and 0xFFFF
        if (eMachine != EM_AARCH64) {
            return ElfValidationResult(false, false, 0L, "Expected EM_AARCH64 (183), found $eMachine.")
        }

        val ePhoff = buf.getLong(32).toInt()
        val ePhentsize = buf.getShort(54).toInt() and 0xFFFF
        val ePhnum = buf.getShort(56).toInt() and 0xFFFF
        if (ePhoff <= 0 || ePhentsize < 56 || ePhnum <= 0 || ePhoff + ePhentsize * ePhnum > elfBytes.size) {
            return ElfValidationResult(true, false, 0L, "Invalid program header table bounds.")
        }

        var minAlign = Long.MAX_VALUE
        var loadCount = 0
        for (i in 0 until ePhnum) {
            val ph = ePhoff + i * ePhentsize
            val pType = buf.getInt(ph)
            if (pType == PT_LOAD) {
                loadCount++
                val pAlign = buf.getLong(ph + 48)
                if (pAlign < minAlign) minAlign = pAlign
            }
        }
        if (loadCount == 0) {
            return ElfValidationResult(true, false, 0L, "No PT_LOAD segments found.")
        }
        val aligned = minAlign >= MIN_PAGE_ALIGN
        return ElfValidationResult(
            validArm64 = true,
            aligned16Kb = aligned,
            minLoadAlign = minAlign,
            error = if (aligned) null else "PT_LOAD p_align=0x${minAlign.toString(16)} < 0x4000 (16 KB required for Android 16)."
        )
    }

    /**
     * Parses ELF64 PT_DYNAMIC + PT_LOAD headers to extract exact DT_NEEDED shared library dependencies.
     * Returns empty list for synthetic minimal ELF stubs without a PT_DYNAMIC segment.
     */
    fun extractDtNeeded(elfBytes: ByteArray): List<String> {
        if (elfBytes.size < 64) return emptyList()
        if (elfBytes[0] != 0x7F.toByte() ||
            elfBytes[1] != 'E'.code.toByte() ||
            elfBytes[2] != 'L'.code.toByte() ||
            elfBytes[3] != 'F'.code.toByte() ||
            (elfBytes[4].toInt() and 0xFF) != EI_CLASS_64
        ) {
            return emptyList()
        }
        val buf = ByteBuffer.wrap(elfBytes).order(ByteOrder.LITTLE_ENDIAN)
        val ePhoff = buf.getLong(32).toInt()
        val ePhentsize = buf.getShort(54).toInt() and 0xFFFF
        val ePhnum = buf.getShort(56).toInt() and 0xFFFF
        if (ePhoff <= 0 || ePhentsize < 56 || ePhnum <= 0 || ePhoff + ePhentsize * ePhnum > elfBytes.size) {
            return emptyList()
        }

        data class LoadSeg(val pOffset: Long, val pVaddr: Long, val pFilesz: Long)
        val loadSegs = mutableListOf<LoadSeg>()
        var dynOffset = -1L
        var dynSize = 0L

        for (i in 0 until ePhnum) {
            val ph = ePhoff + i * ePhentsize
            val pType = buf.getInt(ph)
            if (pType == PT_LOAD) {
                loadSegs += LoadSeg(
                    pOffset = buf.getLong(ph + 8),
                    pVaddr = buf.getLong(ph + 16),
                    pFilesz = buf.getLong(ph + 32)
                )
            } else if (pType == 2 /* PT_DYNAMIC */) {
                dynOffset = buf.getLong(ph + 8)
                dynSize = buf.getLong(ph + 32)
            }
        }
        if (dynOffset < 0L || dynSize < 16L || dynOffset + dynSize > elfBytes.size) return emptyList()

        val neededOffsets = mutableListOf<Long>()
        var strtabVaddr = -1L
        var strtabSize = 0L
        var pos = dynOffset.toInt()
        val end = (dynOffset + dynSize).toInt()
        while (pos + 16 <= end) {
            val dTag = buf.getLong(pos)
            val dVal = buf.getLong(pos + 8)
            when (dTag) {
                0L /* DT_NULL */ -> break
                1L /* DT_NEEDED */ -> neededOffsets += dVal
                5L /* DT_STRTAB */ -> strtabVaddr = dVal
                10L /* DT_STRSZ */ -> strtabSize = dVal
            }
            pos += 16
        }
        if (neededOffsets.isEmpty() || strtabVaddr < 0L) return emptyList()

        // Map DT_STRTAB virtual address to file offset via PT_LOAD segments (or direct offset fallback)
        var strtabFileOff = -1L
        for (seg in loadSegs) {
            if (strtabVaddr >= seg.pVaddr && strtabVaddr < seg.pVaddr + seg.pFilesz) {
                strtabFileOff = seg.pOffset + (strtabVaddr - seg.pVaddr)
                break
            }
        }
        if (strtabFileOff < 0L && strtabVaddr < elfBytes.size) {
            strtabFileOff = strtabVaddr
        }
        if (strtabFileOff < 0L || strtabFileOff >= elfBytes.size) return emptyList()

        val maxEnd = if (strtabSize > 0L) minOf(elfBytes.size.toLong(), strtabFileOff + strtabSize).toInt() else elfBytes.size
        val out = mutableListOf<String>()
        for (off in neededOffsets) {
            val start = (strtabFileOff + off).toInt()
            if (start < strtabFileOff || start >= maxEnd) continue
            var p = start
            while (p < maxEnd && elfBytes[p] != 0.toByte()) p++
            if (p > start) {
                out += String(elfBytes, start, p - start, StandardCharsets.UTF_8)
            }
        }
        return out
    }
}

/**
 * Strict UTF-8 JSON parser that REJECTS duplicate keys at every nesting depth and trailing garbage.
 */
object StrictJsonParser {

    fun parseAny(rawUtf8Bytes: ByteArray): Any? {
        val decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val text = try {
            decoder.decode(ByteBuffer.wrap(rawUtf8Bytes)).toString()
        } catch (e: Exception) {
            throw StrictJsonException("Invalid UTF-8 in JSON: ${e.message}")
        }
        val parser = Parser(text)
        val value = parser.parseValue()
        parser.skipWs()
        if (!parser.eof()) {
            throw StrictJsonException("Trailing non-whitespace characters at offset ${parser.pos}.")
        }
        return value
    }

    fun parseObject(rawUtf8Bytes: ByteArray): Map<String, Any?> {
        val value = parseAny(rawUtf8Bytes)
        @Suppress("UNCHECKED_CAST")
        return value as? Map<String, Any?>
            ?: throw StrictJsonException("Top-level JSON value must be an object.")
    }

    private class Parser(private val s: String) {
        var pos = 0

        fun eof(): Boolean = pos >= s.length

        fun skipWs() {
            while (!eof() && s[pos] in charArrayOf(' ', '\t', '\r', '\n')) pos++
        }

        fun parseValue(): Any? {
            skipWs()
            if (eof()) throw StrictJsonException("Unexpected end of JSON.")
            return when (val c = s[pos]) {
                '{' -> parseObj()
                '[' -> parseArr()
                '"' -> parseStr()
                't' -> expectLiteral("true", true)
                'f' -> expectLiteral("false", false)
                'n' -> expectLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw StrictJsonException("Unexpected character '$c' at offset $pos.")
            }
        }

        private fun parseObj(): Map<String, Any?> {
            pos++ // '{'
            skipWs()
            val map = LinkedHashMap<String, Any?>()
            if (!eof() && s[pos] == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                if (eof() || s[pos] != '"') {
                    throw StrictJsonException("Expected string key at offset $pos.")
                }
                val key = parseStr()
                if (map.containsKey(key)) {
                    throw StrictJsonException("Duplicate JSON key rejected: '$key'.")
                }
                skipWs()
                if (eof() || s[pos] != ':') {
                    throw StrictJsonException("Expected ':' after key '$key' at offset $pos.")
                }
                pos++
                map[key] = parseValue()
                skipWs()
                if (eof()) throw StrictJsonException("Unterminated JSON object.")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw StrictJsonException("Expected ',' or '}' at offset $pos.")
                }
            }
        }

        private fun parseArr(): List<Any?> {
            pos++ // '['
            skipWs()
            val list = ArrayList<Any?>()
            if (!eof() && s[pos] == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(parseValue())
                skipWs()
                if (eof()) throw StrictJsonException("Unterminated JSON array.")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw StrictJsonException("Expected ',' or ']' at offset $pos.")
                }
            }
        }

        private fun parseStr(): String {
            pos++ // '"'
            val sb = StringBuilder()
            while (!eof()) {
                val c = s[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (eof()) throw StrictJsonException("Unterminated escape sequence.")
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) throw StrictJsonException("Invalid \\u escape.")
                                val hex = s.substring(pos, pos + 4)
                                sb.append(hex.toInt(16).toChar())
                                pos += 4
                            }
                            else -> throw StrictJsonException("Invalid escape '\\$esc'.")
                        }
                    }
                    else -> {
                        if (c.code < 0x20) throw StrictJsonException("Unescaped control char in string.")
                        sb.append(c)
                    }
                }
            }
            throw StrictJsonException("Unterminated JSON string.")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (s[pos] == '-') pos++
            while (!eof() && s[pos] in '0'..'9') pos++
            var isFloat = false
            if (!eof() && s[pos] == '.') {
                isFloat = true
                pos++
                while (!eof() && s[pos] in '0'..'9') pos++
            }
            if (!eof() && (s[pos] == 'e' || s[pos] == 'E')) {
                isFloat = true
                pos++
                if (!eof() && (s[pos] == '+' || s[pos] == '-')) pos++
                while (!eof() && s[pos] in '0'..'9') pos++
            }
            val token = s.substring(start, pos)
            return try {
                if (isFloat) token.toDouble() else token.toLong()
            } catch (e: NumberFormatException) {
                throw StrictJsonException("Invalid number '$token'.")
            }
        }

        private fun expectLiteral(lit: String, value: Any?): Any? {
            if (!s.startsWith(lit, pos)) {
                throw StrictJsonException("Expected '$lit' at offset $pos.")
            }
            pos += lit.length
            return value
        }
    }
}

object Sha256Util {
    fun digestBytes(bytes: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(bytes)

    fun hex(bytes: ByteArray): String =
        digestBytes(bytes).joinToString("") { "%02x".format(it) }

    fun colonHex(digest: ByteArray): String =
        digest.joinToString(":") { "%02X".format(it) }
}
