/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Streaming clean-room APK ZIP writer ensuring Android 15/16 alignment rules:
 * - Stored native libraries (*.so): 16,384-byte (16 KB) page-aligned
 * - Stored resources.arsc, classes*.dex, and other stored assets: 4-byte aligned
 * - Unmodified entries from source ZipFile are streamed in 64 KB chunks (low heap pressure)
 */
class AlignedApkZipWriter(rawOut: OutputStream) : AutoCloseable {
    private val countingOut = CountingOutputStream(rawOut)
    private val zos = ZipOutputStream(countingOut)
    private val writtenEntries = HashSet<String>()

    companion object {
        const val ALIGN_4B = 4
        const val ALIGN_16KB = 16384

        fun requiredAlignmentFor(entryName: String): Int = when {
            entryName.endsWith(".so", ignoreCase = true) -> ALIGN_16KB
            else -> ALIGN_4B
        }

        fun shouldStoreUncompressed(entryName: String, originalMethod: Int): Boolean {
            if (entryName == "resources.arsc") return true
            if (entryName.endsWith(".so", ignoreCase = true)) return true
            return originalMethod == ZipEntry.STORED
        }
    }

    fun writeEntry(name: String, data: ByteArray, storeUncompressed: Boolean) {
        if (!writtenEntries.add(name)) {
            throw IllegalStateException("Duplicate APK ZIP entry prevented: '$name'")
        }
        val entry = ZipEntry(name)
        entry.time = 0L

        if (storeUncompressed) {
            val crc = CRC32().apply { update(data) }.value
            entry.method = ZipEntry.STORED
            entry.size = data.size.toLong()
            entry.compressedSize = data.size.toLong()
            entry.crc = crc
            applyAlignmentPadding(entry, name)
        } else {
            entry.method = ZipEntry.DEFLATED
        }

        zos.putNextEntry(entry)
        zos.write(data)
        zos.closeEntry()
    }

    /**
     * Streams an unmodified entry directly from source ZipFile using a 64 KB buffer
     * without loading large assets into heap memory.
     */
    fun copyEntryStreaming(zip: ZipFile, srcEntry: ZipEntry) {
        val name = srcEntry.name
        if (!writtenEntries.add(name)) {
            // Defensively skip duplicate entry in malformed source APK rather than failing mid-stream
            return
        }
        val store = shouldStoreUncompressed(name, srcEntry.method)
        val outEntry = ZipEntry(name)
        outEntry.time = 0L

        if (store) {
            outEntry.method = ZipEntry.STORED
            if (srcEntry.size >= 0L && srcEntry.crc >= 0L) {
                outEntry.size = srcEntry.size
                outEntry.compressedSize = srcEntry.size
                outEntry.crc = srcEntry.crc
            } else {
                // Fallback: compute size & CRC if central directory lacked them
                val (size, crc) = computeSizeAndCrc(zip.getInputStream(srcEntry))
                outEntry.size = size
                outEntry.compressedSize = size
                outEntry.crc = crc
            }
            applyAlignmentPadding(outEntry, name)
        } else {
            outEntry.method = ZipEntry.DEFLATED
        }

        zos.putNextEntry(outEntry)
        zip.getInputStream(srcEntry).use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                zos.write(buf, 0, read)
            }
        }
        zos.closeEntry()
    }

    private fun applyAlignmentPadding(entry: ZipEntry, name: String) {
        val alignment = requiredAlignmentFor(name)
        val nameBytesLen = name.toByteArray(StandardCharsets.UTF_8).size
        val unalignedDataOffset = countingOut.bytesWritten + 30L + nameBytesLen
        val remainder = (unalignedDataOffset % alignment).toInt()
        val padLen = if (remainder == 0) 0 else alignment - remainder
        if (padLen > 0) {
            entry.extra = ByteArray(padLen)
        }
    }

    private fun computeSizeAndCrc(input: InputStream): Pair<Long, Long> {
        val crc = CRC32()
        var total = 0L
        input.use {
            val buf = ByteArray(64 * 1024)
            while (true) {
                val r = it.read(buf)
                if (r <= 0) break
                crc.update(buf, 0, r)
                total += r
            }
        }
        return total to crc.value
    }

    override fun close() {
        zos.close()
    }

    private class CountingOutputStream(out: OutputStream) : FilterOutputStream(out) {
        var bytesWritten: Long = 0L
            private set

        override fun write(b: Int) {
            out.write(b)
            bytesWritten += 1L
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            out.write(b, off, len)
            bytesWritten += len.toLong()
        }
    }
}
