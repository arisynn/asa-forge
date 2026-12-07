/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core

import com.asaforge.core.packager.AlignedApkZipWriter
import com.asaforge.core.split.OfflineLibraryStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class OfflineLibraryStoreTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun importsApksBundleInspectsMetadataWithoutInstallingAndPersistsAcrossReload() {
        val work = tempFolder.newFolder("offline_lib")
        val baseApk = File(work, "base.apk")
        val abiSplit = File(work, "split_config.arm64_v8a.apk")

        AlignedApkZipWriter(baseApk.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", buildAxml("org.example.importedgame", "2.4.0", 240), false)
            w.writeEntry("classes.dex", "dex\n035\u0000HOST".toByteArray(), true)
        }
        AlignedApkZipWriter(abiSplit.outputStream().buffered()).use { w ->
            w.writeEntry("AndroidManifest.xml", buildSplitAxml("org.example.importedgame", "config.arm64_v8a"), false)
            w.writeEntry("lib/arm64-v8a/libengine.so", ByteArray(64), true)
        }

        val apksBundle = File(work, "imported_game.apks")
        ZipOutputStream(apksBundle.outputStream().buffered()).use { z ->
            for (f in listOf(baseApk, abiSplit)) {
                z.putNextEntry(ZipEntry(f.name))
                z.write(f.readBytes())
                z.closeEntry()
            }
        }

        val storeDir = File(work, "store")
        val store1 = OfflineLibraryStore(storeDir)
        val res = store1.importBundleFile(apksBundle, displayNameHint = "Imported Game")
        assertEquals("org.example.importedgame", res.entry.packageName)
        assertEquals("Imported Game", res.entry.displayName)
        assertEquals("2.4.0", res.entry.versionName)
        assertEquals(240L, res.entry.versionCode)
        assertEquals(2, res.entry.splitCount)
        assertEquals("APKS", res.entry.sourceFormat)
        assertTrue(res.entry.splitComplete)
        assertEquals(listOf("arm64-v8a"), res.entry.abis)

        // Reload in fresh instance
        val store2 = OfflineLibraryStore(storeDir)
        val reloaded = store2.findEntry("org.example.importedgame")
        assertNotNull(reloaded)
        assertEquals(2, reloaded!!.splitCount)
        val splitSet = store2.resolveSplitSet("org.example.importedgame")
        assertNotNull(splitSet)
        assertEquals(2, splitSet!!.allApks.size)

        assertTrue(store2.removeEntry("org.example.importedgame"))
        assertNull(store2.findEntry("org.example.importedgame"))
    }

    private fun buildAxml(pkg: String, vName: String, vCode: Int): ByteArray {
        val strings = listOf(
            "http://schemas.android.com/apk/res/android",
            "manifest", "package", pkg, "versionName", vName, "versionCode"
        )
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = strData.size()
            val s = strings[i]
            val b = s.toByteArray(StandardCharsets.UTF_16LE)
            strData.write(s.length and 0xFF); strData.write((s.length shr 8) and 0xFF)
            strData.write(b); strData.write(0); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strBytes = strData.toByteArray()
        val spSize = 28 + strings.size * 4 + strBytes.size
        val spBuf = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(1); spBuf.putShort(28); spBuf.putInt(spSize)
        spBuf.putInt(strings.size); spBuf.putInt(0); spBuf.putInt(0)
        spBuf.putInt(28 + strings.size * 4); spBuf.putInt(0)
        offsets.forEach { spBuf.putInt(it) }; spBuf.put(strBytes)

        val attrs = listOf(
            intArrayOf(-1, 2, 3, 3, 3),
            intArrayOf(0, 4, 5, 3, 5),
            intArrayOf(0, 6, -1, 16, vCode)
        )
        val sz = 36 + attrs.size * 20
        val eBuf = ByteBuffer.allocate(sz).order(ByteOrder.LITTLE_ENDIAN)
        eBuf.putShort(0x0102); eBuf.putShort(16); eBuf.putInt(sz); eBuf.putInt(1); eBuf.putInt(-1)
        eBuf.putInt(-1); eBuf.putInt(1); eBuf.putShort(20); eBuf.putShort(20); eBuf.putShort(attrs.size.toShort())
        eBuf.putShort(0); eBuf.putShort(0); eBuf.putShort(0)
        attrs.forEach { a ->
            eBuf.putInt(a[0]); eBuf.putInt(a[1]); eBuf.putInt(a[2])
            eBuf.putShort(8); eBuf.put(0); eBuf.put(a[3].toByte()); eBuf.putInt(a[4])
        }

        val total = 8 + spSize + sz
        val out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(3); out.putShort(8); out.putInt(total)
        out.put(spBuf.array()); out.put(eBuf.array())
        return out.array()
    }

    private fun buildSplitAxml(pkg: String, splitName: String): ByteArray {
        val strings = listOf("manifest", "package", pkg, "split", splitName)
        val strData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = strData.size()
            val s = strings[i]
            val b = s.toByteArray(StandardCharsets.UTF_16LE)
            strData.write(s.length and 0xFF); strData.write((s.length shr 8) and 0xFF)
            strData.write(b); strData.write(0); strData.write(0)
        }
        while (strData.size() % 4 != 0) strData.write(0)
        val strBytes = strData.toByteArray()
        val spSize = 28 + strings.size * 4 + strBytes.size
        val spBuf = ByteBuffer.allocate(spSize).order(ByteOrder.LITTLE_ENDIAN)
        spBuf.putShort(1); spBuf.putShort(28); spBuf.putInt(spSize)
        spBuf.putInt(strings.size); spBuf.putInt(0); spBuf.putInt(0)
        spBuf.putInt(28 + strings.size * 4); spBuf.putInt(0)
        offsets.forEach { spBuf.putInt(it) }; spBuf.put(strBytes)

        val attrs = listOf(intArrayOf(-1, 1, 2, 3, 2), intArrayOf(-1, 3, 4, 3, 4))
        val sz = 36 + attrs.size * 20
        val eBuf = ByteBuffer.allocate(sz).order(ByteOrder.LITTLE_ENDIAN)
        eBuf.putShort(0x0102); eBuf.putShort(16); eBuf.putInt(sz); eBuf.putInt(1); eBuf.putInt(-1)
        eBuf.putInt(-1); eBuf.putInt(0); eBuf.putShort(20); eBuf.putShort(20); eBuf.putShort(attrs.size.toShort())
        eBuf.putShort(0); eBuf.putShort(0); eBuf.putShort(0)
        attrs.forEach { a ->
            eBuf.putInt(a[0]); eBuf.putInt(a[1]); eBuf.putInt(a[2])
            eBuf.putShort(8); eBuf.put(0); eBuf.put(a[3].toByte()); eBuf.putInt(a[4])
        }

        val total = 8 + spSize + sz
        val out = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(3); out.putShort(8); out.putInt(total)
        out.put(spBuf.array()); out.put(eBuf.array())
        return out.array()
    }
}
