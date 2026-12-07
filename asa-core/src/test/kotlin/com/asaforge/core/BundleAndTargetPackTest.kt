/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core

import com.asaforge.core.packager.AlignedApkZipWriter
import com.asaforge.core.split.BundleArchiveExtractor
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.guard.security.ZipSecurityException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class BundleAndTargetPackTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun importsOfflineApksAndXapkIntoCleanBaselineVault() {
        val work = tempFolder.newFolder("bundle_ok")
        val vault = File(work, "vault")
        val baseApk = buildMinimalApk(File(work, "base.apk"), "org.example.bundleapp", null)
        val splitApk = buildMinimalApk(File(work, "split_config.arm64_v8a.apk"), "org.example.bundleapp", "config.arm64_v8a")

        val apksFile = File(work, "sample.apks")
        ZipOutputStream(apksFile.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("splits/base-master.apk")); z.write(baseApk.readBytes()); z.closeEntry()
            z.putNextEntry(ZipEntry("splits/base-arm64_v8a.apk")); z.write(splitApk.readBytes()); z.closeEntry()
            z.putNextEntry(ZipEntry("toc.pb")); z.write(byteArrayOf(1, 2, 3)); z.closeEntry()
        }

        val res = CleanBaselineVault.importOfflineBundle(apksFile, vault, expectedPackageName = "org.example.bundleapp")
        assertEquals("org.example.bundleapp", res.packageName)
        assertEquals(2, res.splitSet.allApks.size)
        assertTrue(CleanBaselineVault.hasBaseline("org.example.bundleapp", vault))
    }

    @Test(expected = ZipSecurityException::class)
    fun rejectsZipSlipInsideApksBundle() {
        val work = tempFolder.newFolder("bundle_slip")
        val badApks = File(work, "evil.apks")
        ZipOutputStream(badApks.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("../../evil.apk")); z.write(byteArrayOf(1, 2, 3)); z.closeEntry()
        }
        BundleArchiveExtractor.extractToSplitSet(badApks, File(work, "out"))
    }

    @Test
    fun rejectsObbExpansionBundleCleanly() {
        val work = tempFolder.newFolder("bundle_obb")
        val xapk = File(work, "game.xapk")
        val baseApk = buildMinimalApk(File(work, "base.apk"), "org.example.obbgame", null)
        ZipOutputStream(xapk.outputStream().buffered()).use { z ->
            z.putNextEntry(ZipEntry("org.example.obbgame.apk")); z.write(baseApk.readBytes()); z.closeEntry()
            z.putNextEntry(ZipEntry("Android/obb/org.example.obbgame/main.1.obb")); z.write(byteArrayOf(9)); z.closeEntry()
        }
        try {
            BundleArchiveExtractor.extractToSplitSet(xapk, File(work, "out"))
            fail("Expected IllegalArgumentException for OBB bundle")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("OBB"))
        }
    }

    private fun buildMinimalApk(outFile: File, pkg: String, splitName: String?): File {
        val axml = buildSyntheticAxml(pkg, splitName)
        AlignedApkZipWriter(outFile.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", axml, storeUncompressed = false)
            w.writeEntry("classes.dex", ByteArray(16), storeUncompressed = true)
        }
        return outFile
    }

    private fun buildSyntheticAxml(pkg: String, splitName: String?): ByteArray {
        val strings = mutableListOf(
            "http://schemas.android.com/apk/res/android",
            "versionCode",
            "versionName",
            "manifest",
            "package",
            pkg,
            "1.0.0",
            "application"
        )
        if (splitName != null) {
            strings += "split"
            strings += splitName
        }
        val resIds = intArrayOf(0, 0x0101021b, 0x0101021c)

        val strData = java.io.ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = strData.size()
            val utf8 = strings[i].toByteArray(StandardCharsets.UTF_8)
            strData.write(strings[i].length)
            strData.write(utf8.size)
            strData.write(utf8)
            strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val poolBytes = strData.toByteArray()
        val stringsStart = 28 + strings.size * 4
        val poolSize = stringsStart + poolBytes.size

        val sp = ByteBuffer.allocate(poolSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0001); putShort(28); putInt(poolSize)
            putInt(strings.size); putInt(0); putInt(1 shl 8)
            putInt(stringsStart); putInt(0)
            offsets.forEach { putInt(it) }
            put(poolBytes)
        }.array()

        val rm = ByteBuffer.allocate(8 + resIds.size * 4).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0180); putShort(8); putInt(8 + resIds.size * 4)
            resIds.forEach { putInt(it) }
        }.array()

        val attrCount = if (splitName != null) 4 else 3
        val manifestChunkSize = 36 + attrCount * 20
        val mc = ByteBuffer.allocate(manifestChunkSize).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0102); putShort(16); putInt(manifestChunkSize)
            putInt(1); putInt(-1)
            putInt(-1); putInt(3)
            putShort(20); putShort(20); putShort(attrCount.toShort())
            putShort(0); putShort(0); putShort(0)
            // package
            putInt(-1); putInt(4); putInt(5); putShort(8); put(0); put(3); putInt(5)
            // versionCode=1
            putInt(0); putInt(1); putInt(-1); putShort(8); put(0); put(16); putInt(1)
            // versionName="1.0.0"
            putInt(0); putInt(2); putInt(6); putShort(8); put(0); put(3); putInt(6)
            if (splitName != null) {
                putInt(-1); putInt(8); putInt(9); putShort(8); put(0); put(3); putInt(9)
            }
        }.array()

        val appChunk = ByteBuffer.allocate(36).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0102); putShort(16); putInt(36)
            putInt(2); putInt(-1)
            putInt(-1); putInt(7)
            putShort(20); putShort(20); putShort(0)
            putShort(0); putShort(0); putShort(0)
        }.array()

        val total = 8 + sp.size + rm.size + mc.size + appChunk.size
        return ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x0003); putShort(8); putInt(total)
            put(sp); put(rm); put(mc); put(appChunk)
        }.array()
    }
}
