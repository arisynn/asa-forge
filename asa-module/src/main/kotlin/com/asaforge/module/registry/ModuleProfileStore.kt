/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.registry

import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.nio.charset.StandardCharsets

data class ModulePresetProfile(
    val profileId: String,
    val name: String,
    val targetPackage: String,
    val enabledModules: Map<String, Int> // moduleId -> versionCode
)

/**
 * Persistent per-target Module Preset Profile store (e.g., "Minimal", "Accessibility", "Full Lua Kit").
 */
class ModuleProfileStore(private val storeFile: File) {

    private val profiles = linkedMapOf<String, ModulePresetProfile>()

    init {
        load()
    }

    @Suppress("UNCHECKED_CAST")
    private fun load() {
        profiles.clear()
        if (!storeFile.exists() || !storeFile.isFile) return
        runCatching {
            val root = StrictJsonParser.parseObject(storeFile.readBytes())
            val list = root["profiles"] as? List<Map<String, Any?>> ?: emptyList()
            for (p in list) {
                val id = (p["profileId"] as? String)?.takeIf { it.isNotBlank() } ?: continue
                val name = (p["name"] as? String)?.takeIf { it.isNotBlank() } ?: id
                val pkg = (p["targetPackage"] as? String)?.takeIf { it.isNotBlank() } ?: continue
                val modsObj = p["enabledModules"] as? Map<String, Any?> ?: emptyMap()
                val mods = linkedMapOf<String, Int>()
                for ((k, v) in modsObj) {
                    val vc = (v as? Number)?.toInt() ?: continue
                    mods[k] = vc
                }
                profiles[id] = ModulePresetProfile(id, name, pkg, mods)
            }
        }
    }

    private fun save() {
        fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
        storeFile.parentFile?.mkdirs()
        val arr = profiles.values.joinToString(",\n") { p ->
            val mods = p.enabledModules.entries.joinToString(",") { (mId, vc) ->
                "\"${esc(mId)}\":$vc"
            }
            """    {"profileId":"${esc(p.profileId)}","name":"${esc(p.name)}","targetPackage":"${esc(p.targetPackage)}","enabledModules":{$mods}}"""
        }
        val json = "{\n  \"schemaVersion\": 1,\n  \"profiles\": [\n$arr\n  ]\n}\n"
        storeFile.writeText(json, StandardCharsets.UTF_8)
    }

    @Synchronized
    fun saveProfile(name: String, targetPackage: String, enabledModules: Map<String, Int>): ModulePresetProfile {
        val cleanName = name.trim().ifEmpty { "Preset" }
        val id = "${targetPackage}__${cleanName.lowercase().replace(Regex("[^a-z0-9]+"), "_")}"
        val profile = ModulePresetProfile(id, cleanName, targetPackage, enabledModules.toMap())
        profiles[id] = profile
        save()
        return profile
    }

    @Synchronized
    fun listForTarget(targetPackage: String): List<ModulePresetProfile> =
        profiles.values.filter { it.targetPackage == targetPackage }

    @Synchronized
    fun deleteProfile(profileId: String): Boolean {
        val removed = profiles.remove(profileId) != null
        if (removed) save()
        return removed
    }
}
