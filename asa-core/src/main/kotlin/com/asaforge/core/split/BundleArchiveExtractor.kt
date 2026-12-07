/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.split

import com.asaforge.core.model.SplitSet
import com.asaforge.guard.security.ZipSecurityException
import java.io.File
import java.io.InputStream
import java.util.zip.ZipFile

/**
 * Hardened streaming extractor for offline Android package bundles:
 * - Single .apk
 * - Google bundletool .apks (root *.apk or splits/*.apk)
 * - Standard .xapk (root/nested *.apk; rejects OBB-dependent archives cleanly rather than producing broken installs)
 *
 * Enforces ZipSlip path validation, duplicate filename rejection, entry count cap, and total byte cap.
 */
object BundleArchiveExtractor {
    private const val MAX_APK_ENTRIES = 32
    private const val MAX_TOTAL_BYTES = 512L * 1024L * 1024L // 512 MB streaming cap

    fun isBundleArchiveName(fileName: String): Boolean {
        val lower = fileName.lowercase()
        return lower.endsWith(".apks") || lower.endsWith(".xapk")
    }

    fun isSingleApk(file: File): Boolean {
        if (!file.isFile) return false
        return runCatching {
            ZipFile(file).use { it.getEntry("AndroidManifest.xml") != null }
        }.getOrDefault(false)
    }

    fun extractToSplitSet(bundleFile: File, outputDir: File): SplitSet {
        require(bundleFile.exists() && bundleFile.isFile) {
            "Bundle file does not exist: ${bundleFile.absolutePath}"
        }
        if (outputDir.exists()) outputDir.deleteRecursively()
        outputDir.mkdirs()

        // If the file itself is a plain APK (has AndroidManifest.xml at root), stage it directly
        if (isSingleApk(bundleFile)) {
            val dst = File(outputDir, "base.apk")
            bundleFile.copyTo(dst, overwrite = true)
            return SplitApkManager.resolveFromFiles(listOf(dst))
        }

        val extractedApks = mutableListOf<File>()
        val seenNames = mutableSetOf<String>()
        var totalExtracted = 0L

        ZipFile(bundleFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                val rawName = entry.name
                validateSafeEntryPath(rawName)
                if (entry.isDirectory) continue

                if (rawName.endsWith(".obb", ignoreCase = true)) {
                    throw IllegalArgumentException(
                        "Bundle contains external OBB expansion file ('$rawName'), which is not supported by offline APK-only patching."
                    )
                }

                if (!rawName.endsWith(".apk", ignoreCase = true)) continue

                if (extractedApks.size >= MAX_APK_ENTRIES) {
                    throw ZipSecurityException("Bundle exceeds maximum APK entry limit ($MAX_APK_ENTRIES).")
                }

                val leafName = rawName.substringAfterLast('/')
                require(leafName.isNotBlank() && !leafName.contains("..")) {
                    "Invalid APK entry name '$rawName'."
                }
                val normalizedKey = leafName.lowercase()
                if (!seenNames.add(normalizedKey)) {
                    throw ZipSecurityException("Duplicate APK filename '$leafName' inside bundle archive.")
                }

                val dstFile = File(outputDir, leafName)
                zip.getInputStream(entry).use { input ->
                    totalExtracted += copyBounded(input, dstFile, MAX_TOTAL_BYTES - totalExtracted)
                }
                extractedApks += dstFile
            }
        }

        require(extractedApks.isNotEmpty()) {
            "No .apk files found inside bundle '${bundleFile.name}'."
        }
        return SplitApkManager.resolveFromFiles(extractedApks)
    }

    private fun validateSafeEntryPath(name: String) {
        if (name.isBlank() || name.startsWith("/") || name.startsWith("\\") ||
            name.contains("..") || name.contains('\\')
        ) {
            throw ZipSecurityException("ZipSlip / unsafe entry path rejected in bundle: '$name'")
        }
    }

    private fun copyBounded(input: InputStream, dest: File, maxRemainingBytes: Long): Long {
        var written = 0L
        dest.outputStream().buffered().use { out ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                written += n
                if (written > maxRemainingBytes) {
                    throw ZipSecurityException("Bundle exceeds maximum total extracted size limit ($MAX_TOTAL_BYTES bytes).")
                }
                out.write(buf, 0, n)
            }
        }
        return written
    }
}
