/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.vault

import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class InstallHistoryEntry(
    val id: String,
    val timestampUtc: String,
    val action: String, // IMPORT_AFMOD, PATCH_BUILD, INSTALL_SESSION, APK_ROLLBACK
    val targetPackage: String,
    val summary: String,
    val moduleIds: List<String>,
    val outputSha256: String
)

data class RollbackSnapshotMeta(
    val snapshotId: String,
    val timestampUtc: String,
    val targetPackage: String,
    val label: String,
    val signerSha256: String,
    val splitCount: Int,
    val moduleIds: List<String>,
    val snapshotDir: File
)

/**
 * Persistent offline history log for .afmod imports, patch builds, installs, and APK rollbacks.
 */
class InstallHistoryStore(private val historyFile: File) {
    private val maxEntries = 60

    fun append(
        action: String,
        targetPackage: String,
        summary: String,
        moduleIds: List<String> = emptyList(),
        outputSha256: String = ""
    ): InstallHistoryEntry {
        val ts = utcNow()
        val entry = InstallHistoryEntry(
            id = "${System.currentTimeMillis()}_${action.lowercase(Locale.ROOT)}",
            timestampUtc = ts,
            action = action,
            targetPackage = targetPackage,
            summary = summary,
            moduleIds = moduleIds,
            outputSha256 = outputSha256
        )
        val all = listEntries().toMutableList()
        all.add(0, entry)
        val trimmed = all.take(maxEntries)
        save(trimmed)
        return entry
    }

    fun listEntries(): List<InstallHistoryEntry> {
        if (!historyFile.exists()) return emptyList()
        return runCatching {
            val root = StrictJsonParser.parseObject(historyFile.readBytes())
            @Suppress("UNCHECKED_CAST")
            val items = root["entries"] as? List<Map<String, Any?>> ?: emptyList()
            items.mapNotNull { m ->
                runCatching {
                    @Suppress("UNCHECKED_CAST")
                    val mods = (m["moduleIds"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()
                    InstallHistoryEntry(
                        id = m["id"] as String,
                        timestampUtc = m["timestampUtc"] as String,
                        action = m["action"] as String,
                        targetPackage = m["targetPackage"] as String,
                        summary = m["summary"] as String,
                        moduleIds = mods,
                        outputSha256 = (m["outputSha256"] as? String) ?: ""
                    )
                }.getOrNull()
            }
        }.getOrDefault(emptyList())
    }

    private fun save(entries: List<InstallHistoryEntry>) {
        fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
        val body = entries.joinToString(",\n") { e ->
            val mods = e.moduleIds.joinToString(",") { "\"${esc(it)}\"" }
            """    {
      "id": "${esc(e.id)}",
      "timestampUtc": "${esc(e.timestampUtc)}",
      "action": "${esc(e.action)}",
      "targetPackage": "${esc(e.targetPackage)}",
      "summary": "${esc(e.summary)}",
      "moduleIds": [$mods],
      "outputSha256": "${esc(e.outputSha256)}"
    }"""
        }
        historyFile.parentFile?.mkdirs()
        historyFile.writeText(
            """{
  "dbSchemaVersion": 1,
  "entries": [
$body
  ]
}
""",
            StandardCharsets.UTF_8
        )
    }

    private fun utcNow(): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(Date())
    }
}

/**
 * APK Rollback Vault (strictly APK rollback — NOT app-data recovery after uninstall!).
 * Stores same-signer signed patched split snapshots so users can roll back in-place across
 * module revisions without losing target app data, while explicitly distinguishing cross-signer
 * original baseline restores that require uninstalling and clearing target app data.
 */
class ApkRollbackManager(private val rollbackRoot: File) {
    private val maxSnapshotsPerPackage = 5

    fun saveSnapshot(
        targetPackage: String,
        label: String,
        signerSha256: String,
        moduleIds: List<String>,
        apkFiles: List<File>
    ): RollbackSnapshotMeta {
        require(apkFiles.isNotEmpty()) { "Cannot save empty rollback snapshot." }

        val latest = listSnapshots(targetPackage).firstOrNull()
        if (latest != null &&
            latest.label == label &&
            latest.signerSha256.equals(signerSha256, ignoreCase = true) &&
            latest.splitCount == apkFiles.size &&
            latest.moduleIds == moduleIds
        ) {
            return latest
        }

        val pkgDir = File(rollbackRoot, targetPackage)
        val snapId = "snap_${System.currentTimeMillis()}"
        val snapDir = File(pkgDir, snapId).apply { mkdirs() }

        apkFiles.forEach { src ->
            src.copyTo(File(snapDir, src.name), overwrite = true)
        }

        val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val mods = moduleIds.joinToString(",") { "\"${esc(it)}\"" }
        val metaJson = """{
  "snapshotId": "$snapId",
  "timestampUtc": "$ts",
  "targetPackage": "${esc(targetPackage)}",
  "label": "${esc(label)}",
  "signerSha256": "${esc(signerSha256)}",
  "splitCount": ${apkFiles.size},
  "moduleIds": [$mods]
}
"""
        File(snapDir, "snapshot_meta.json").writeText(metaJson, StandardCharsets.UTF_8)

        pruneOldSnapshots(pkgDir)

        return RollbackSnapshotMeta(
            snapshotId = snapId,
            timestampUtc = ts,
            targetPackage = targetPackage,
            label = label,
            signerSha256 = signerSha256,
            splitCount = apkFiles.size,
            moduleIds = moduleIds,
            snapshotDir = snapDir
        )
    }

    fun listSnapshots(targetPackage: String): List<RollbackSnapshotMeta> {
        val pkgDir = File(rollbackRoot, targetPackage)
        if (!pkgDir.exists() || !pkgDir.isDirectory) return emptyList()
        return pkgDir.listFiles { f -> f.isDirectory && File(f, "snapshot_meta.json").exists() }
            .orEmpty()
            .mapNotNull { dir ->
                runCatching {
                    val obj = StrictJsonParser.parseObject(File(dir, "snapshot_meta.json").readBytes())
                    @Suppress("UNCHECKED_CAST")
                    val mods = (obj["moduleIds"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()
                    RollbackSnapshotMeta(
                        snapshotId = obj["snapshotId"] as String,
                        timestampUtc = obj["timestampUtc"] as String,
                        targetPackage = obj["targetPackage"] as String,
                        label = obj["label"] as String,
                        signerSha256 = (obj["signerSha256"] as? String) ?: "",
                        splitCount = (obj["splitCount"] as Number).toInt(),
                        moduleIds = mods,
                        snapshotDir = dir
                    )
                }.getOrNull()
            }
            .sortedByDescending { it.snapshotId }
    }

    fun deleteSnapshot(meta: RollbackSnapshotMeta) {
        if (meta.snapshotDir.exists()) meta.snapshotDir.deleteRecursively()
    }

    private fun pruneOldSnapshots(pkgDir: File) {
        val dirs = pkgDir.listFiles { f -> f.isDirectory }
            .orEmpty()
            .sortedByDescending { it.name }
        if (dirs.size > maxSnapshotsPerPackage) {
            dirs.drop(maxSnapshotsPerPackage).forEach { it.deleteRecursively() }
        }
    }
}
