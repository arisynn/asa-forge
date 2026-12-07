/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.registry

import com.asaforge.guard.security.StrictJsonParser
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.format.ParsedAfmod
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import java.nio.charset.StandardCharsets

data class RegisteredModuleRecord(
    val moduleId: String,
    val name: String,
    val version: String,
    val versionCode: Int,
    val author: String,
    val targetPackage: String,
    val trustLevel: PublisherTrustLevel,
    val publisherKeySha256: String,
    val archiveSha256: String,
    val blobRelativePath: String,
    val enabled: Boolean
)

/**
 * Persistent offline .afmod registry storing immutable verified module archives and enabled states.
 */
class ModuleRegistryStore(
    private val registryRoot: File,
    private val trustStore: PublisherTrustStore
) {
    private val indexFile = File(registryRoot, "registry_index.json")
    private val blobsDir = File(registryRoot, "blobs")

    fun importAfmod(afmodBytes: ByteArray, autoEnable: Boolean = true, requireTrustedPublisher: Boolean = true): ParsedAfmod {
        val parsed = AfmodParser.parseAndVerify(
            afmodBytes = afmodBytes,
            builtinTrustedFingerprints = trustStore.getBuiltinFingerprints(),
            userPinnedFingerprints = trustStore.getUserPinnedFingerprints(),
            requireValidSignature = true
        )

        if (requireTrustedPublisher &&
            parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_BUILTIN &&
            parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_USER_PINNED
        ) {
            throw SecurityException(
                "Publisher key ${parsed.signatureReport.publisherKeySha256} is not trusted. " +
                    "Pin this publisher fingerprint explicitly before importing."
            )
        }

        val m = parsed.manifest
        val safeDirName = m.moduleId.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        val relPath = "$safeDirName/${m.versionCode}.afmod"
        val blobFile = File(blobsDir, relPath)
        blobFile.parentFile?.mkdirs()
        blobFile.writeBytes(afmodBytes)

        val current = listRecords().toMutableList()
        // Replace same moduleId+versionCode if re-imported; if another version of same moduleId exists, disable old when enabling new
        current.removeAll { it.moduleId == m.moduleId && it.versionCode == m.versionCode }
        if (autoEnable) {
            for (i in current.indices) {
                if (current[i].moduleId == m.moduleId && current[i].enabled) {
                    current[i] = current[i].copy(enabled = false)
                }
            }
        }
        current.add(
            RegisteredModuleRecord(
                moduleId = m.moduleId,
                name = m.name,
                version = m.version,
                versionCode = m.versionCode,
                author = m.author,
                targetPackage = m.targetPackage,
                trustLevel = parsed.signatureReport.trustLevel,
                publisherKeySha256 = parsed.signatureReport.publisherKeySha256,
                archiveSha256 = parsed.archiveSha256,
                blobRelativePath = relPath,
                enabled = autoEnable
            )
        )
        saveRecords(current)
        return parsed
    }

    fun listRecords(): List<RegisteredModuleRecord> {
        if (!indexFile.exists()) return emptyList()
        val root = StrictJsonParser.parseObject(indexFile.readBytes())
        @Suppress("UNCHECKED_CAST")
        val items = root["modules"] as? List<Map<String, Any?>> ?: return emptyList()
        return items.mapNotNull { m ->
            runCatching {
                RegisteredModuleRecord(
                    moduleId = m["moduleId"] as String,
                    name = m["name"] as String,
                    version = m["version"] as String,
                    versionCode = (m["versionCode"] as Number).toInt(),
                    author = m["author"] as String,
                    targetPackage = m["targetPackage"] as String,
                    trustLevel = PublisherTrustLevel.valueOf(m["trustLevel"] as String),
                    publisherKeySha256 = m["publisherKeySha256"] as String,
                    archiveSha256 = m["archiveSha256"] as String,
                    blobRelativePath = m["blobRelativePath"] as String,
                    enabled = (m["enabled"] as? Boolean) ?: false
                )
            }.getOrNull()
        }
    }

    fun setModuleEnabled(moduleId: String, versionCode: Int, enabled: Boolean) {
        val list = listRecords().map { r ->
            when {
                r.moduleId == moduleId && r.versionCode == versionCode -> r.copy(enabled = enabled)
                enabled && r.moduleId == moduleId -> r.copy(enabled = false)
                else -> r
            }
        }
        saveRecords(list)
    }

    fun deleteModuleVersion(moduleId: String, versionCode: Int): Boolean {
        val current = listRecords().toMutableList()
        val removed = current.filter { it.moduleId == moduleId && it.versionCode == versionCode }
        if (removed.isEmpty()) return false
        removed.forEach { rec -> File(blobsDir, rec.blobRelativePath).delete() }
        current.removeAll { it.moduleId == moduleId && it.versionCode == versionCode }
        saveRecords(current)
        return true
    }

    fun readRawAfmodBytes(record: RegisteredModuleRecord): ByteArray {
        val f = File(blobsDir, record.blobRelativePath)
        require(f.exists()) { "Module blob missing: ${record.blobRelativePath}" }
        return f.readBytes()
    }

    fun loadRecordPayloadOrNull(record: RegisteredModuleRecord): AsaModulePayload? {
        return runCatching {
            val raw = readRawAfmodBytes(record)
            val parsed = AfmodParser.parseAndVerify(
                afmodBytes = raw,
                builtinTrustedFingerprints = trustStore.getBuiltinFingerprints(),
                userPinnedFingerprints = trustStore.getUserPinnedFingerprints(),
                requireValidSignature = true
            )
            parsed.modulePayload
        }.getOrNull()
    }

    /**
     * Re-verifies every enabled .afmod archive AND live publisher trust status from disk before handing
     * payloads to AsaCore MultiModulePackager. Revoked/unpinned publishers are rejected immediately
     * regardless of cached registry_index.json metadata.
     */
    fun loadVerifiedPayloadsForTarget(
        targetPackage: String,
        requireTrustedPublisher: Boolean = true
    ): List<AsaModulePayload> {
        val enabled = listRecords().filter { it.enabled && it.targetPackage == targetPackage }
        val builtinFps = trustStore.getBuiltinFingerprints()
        val pinnedFps = trustStore.getUserPinnedFingerprints()
        return enabled.map { rec ->
            val raw = readRawAfmodBytes(rec)
            val parsed = AfmodParser.parseAndVerify(
                afmodBytes = raw,
                builtinTrustedFingerprints = builtinFps,
                userPinnedFingerprints = pinnedFps,
                requireValidSignature = true
            )
            if (requireTrustedPublisher &&
                parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_BUILTIN &&
                parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_USER_PINNED
            ) {
                throw SecurityException(
                    "Publisher key ${parsed.signatureReport.publisherKeySha256} for module '${rec.moduleId}' " +
                        "is no longer trusted (revoked or unpinned from PublisherTrustStore)."
                )
            }
            parsed.modulePayload
        }
    }

    private fun saveRecords(records: List<RegisteredModuleRecord>) {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val arr = records.joinToString(",\n") { r ->
            """    {
      "moduleId": "${esc(r.moduleId)}",
      "name": "${esc(r.name)}",
      "version": "${esc(r.version)}",
      "versionCode": ${r.versionCode},
      "author": "${esc(r.author)}",
      "targetPackage": "${esc(r.targetPackage)}",
      "trustLevel": "${r.trustLevel.name}",
      "publisherKeySha256": "${esc(r.publisherKeySha256)}",
      "archiveSha256": "${esc(r.archiveSha256)}",
      "blobRelativePath": "${esc(r.blobRelativePath)}",
      "enabled": ${r.enabled}
    }"""
        }
        val json = """{
  "dbSchemaVersion": 1,
  "modules": [
$arr
  ]
}
"""
        registryRoot.mkdirs()
        indexFile.writeText(json, StandardCharsets.UTF_8)
    }
}
