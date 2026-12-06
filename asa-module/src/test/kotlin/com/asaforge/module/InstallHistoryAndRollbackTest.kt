package com.asaforge.module

import com.asaforge.module.vault.ApkRollbackManager
import com.asaforge.module.vault.InstallHistoryStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class InstallHistoryAndRollbackTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun recordsHistoryAndManagesApkRollbackSnapshots() {
        val work = tempFolder.newFolder("vault_test")
        val history = InstallHistoryStore(File(work, "history.json"))
        history.append("IMPORT_AFMOD", "com.asaforge.sandbox.basic", "Imported hello v1.0.0", listOf("mod.hello"), "abc123")
        history.append("PATCH_BUILD", "com.asaforge.sandbox.basic", "Built 2-module APK", listOf("mod.hello", "mod.overlay"), "def456")

        val entries = history.listEntries()
        assertEquals(2, entries.size)
        assertEquals("PATCH_BUILD", entries[0].action)
        assertEquals(listOf("mod.hello", "mod.overlay"), entries[0].moduleIds)

        val rollback = ApkRollbackManager(File(work, "rollback"))
        val fakeBase = File(work, "base.apk").apply { writeBytes("BASE".toByteArray()) }
        val fakeSplit = File(work, "split_arm64.apk").apply { writeBytes("SPLIT".toByteArray()) }

        val snap = rollback.saveSnapshot(
            targetPackage = "com.asaforge.sandbox.split",
            label = "1-module stable",
            signerSha256 = "AA:BB",
            moduleIds = listOf("com.asaforge.mod.split_probe"),
            apkFiles = listOf(fakeBase, fakeSplit)
        )
        assertEquals(2, snap.splitCount)
        assertTrue(File(snap.snapshotDir, "base.apk").exists())
        assertTrue(File(snap.snapshotDir, "split_arm64.apk").exists())

        val listed = rollback.listSnapshots("com.asaforge.sandbox.split")
        assertEquals(1, listed.size)
        assertEquals("1-module stable", listed.first().label)

        // Saving identical consecutive snapshot MUST deduplicate cleanly
        rollback.saveSnapshot(
            targetPackage = "com.asaforge.sandbox.split",
            label = "1-module stable",
            signerSha256 = "AA:BB",
            moduleIds = listOf("com.asaforge.mod.split_probe"),
            apkFiles = listOf(fakeBase, fakeSplit)
        )
        assertEquals(1, rollback.listSnapshots("com.asaforge.sandbox.split").size)
    }
}
