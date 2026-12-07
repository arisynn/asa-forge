/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.deps

import com.asaforge.module.model.ApkEntryMutation
import com.asaforge.module.model.AsaModulePayload
import java.util.Locale

class ModuleDependencyException(message: String) : IllegalStateException(message)

/**
 * Resolves module load order via topological sort while detecting:
 * - Duplicate module IDs
 * - Missing required dependencies or insufficient dependency versionCode
 * - Circular dependencies
 * - Native library (.so) filename collisions across enabled modules
 * - APK entry add/replace/remove destination collisions across enabled modules
 */
object DependencyResolver {

    fun resolveLoadOrder(modules: List<AsaModulePayload>): List<AsaModulePayload> {
        val byId = LinkedHashMap<String, AsaModulePayload>()
        val nativeLibOwners = HashMap<String, String>()
        // Maps (normalizedTargetApk, destinationPath) -> (moduleId, opLabel)
        val entryMutationOwners = HashMap<Pair<String, String>, Pair<String, String>>()
        // Maps destinationPath -> (moduleId, opLabel) for wildcard-target legacy removeEntries
        val globalRemovalOwners = HashMap<String, String>()

        fun normalizeTarget(targetApk: String?): String =
            (targetApk?.trim()?.ifEmpty { ApkEntryMutation.DEFAULT_TARGET_APK } ?: "*").lowercase(Locale.ROOT)

        fun claimEntry(targetApk: String?, destPath: String, moduleId: String, opLabel: String) {
            val normTarget = normalizeTarget(targetApk)
            if (normTarget == "*") {
                val prevGlobal = globalRemovalOwners.put(destPath, moduleId)
                if (prevGlobal != null && prevGlobal != moduleId) {
                    throw ModuleDependencyException(
                        "APK entry collision on '$destPath': both '$prevGlobal' and '$moduleId' modify this path."
                    )
                }
                val conflicting = entryMutationOwners.entries.firstOrNull { (k, v) ->
                    k.second == destPath && v.first != moduleId
                }
                if (conflicting != null) {
                    throw ModuleDependencyException(
                        "APK entry collision on '${conflicting.key.first}::$destPath': " +
                            "'${conflicting.value.first}' (${conflicting.value.second}) conflicts with '$moduleId' ($opLabel)."
                    )
                }
            } else {
                val globalOwner = globalRemovalOwners[destPath]
                if (globalOwner != null && globalOwner != moduleId) {
                    throw ModuleDependencyException(
                        "APK entry collision on '$normTarget::$destPath': " +
                            "'$globalOwner' (REMOVE) conflicts with '$moduleId' ($opLabel)."
                    )
                }
                val key = normTarget to destPath
                val prev = entryMutationOwners.put(key, moduleId to opLabel)
                if (prev != null && prev.first != moduleId) {
                    throw ModuleDependencyException(
                        "APK entry collision on '$normTarget::$destPath': " +
                            "'${prev.first}' (${prev.second}) conflicts with '$moduleId' ($opLabel)."
                    )
                }
            }
        }

        for (m in modules) {
            if (byId.containsKey(m.moduleId)) {
                throw ModuleDependencyException("Duplicate moduleId in active selection: '${m.moduleId}'.")
            }
            byId[m.moduleId] = m

            for (libName in m.nativeLibsArm64.keys) {
                val prev = nativeLibOwners.put(libName, m.moduleId)
                if (prev != null) {
                    throw ModuleDependencyException(
                        "Native library collision on '$libName' between '$prev' and '${m.moduleId}'."
                    )
                }
                claimEntry(ApkEntryMutation.DEFAULT_TARGET_APK, "lib/arm64-v8a/$libName", m.moduleId, "NATIVE_LIB")
            }

            for (add in m.addEntries) {
                claimEntry(add.targetApk, add.destinationPath, m.moduleId, "ADD")
            }
            for (rep in m.replaceEntries) {
                claimEntry(rep.targetApk, rep.destinationPath, m.moduleId, "REPLACE")
            }
            for (rem in m.effectiveRemovals()) {
                claimEntry(rem.targetApk, rem.destinationPath, m.moduleId, "REMOVE")
            }
        }

        // Validate dependencies
        for (m in modules) {
            for (dep in m.dependencies) {
                val target = byId[dep.moduleId]
                if (target == null) {
                    if (!dep.optional) {
                        throw ModuleDependencyException(
                            "Module '${m.moduleId}' requires missing dependency '${dep.moduleId}' (>= ${dep.minVersionCode})."
                        )
                    }
                } else if (target.versionCode < dep.minVersionCode) {
                    throw ModuleDependencyException(
                        "Module '${m.moduleId}' requires '${dep.moduleId}' >= ${dep.minVersionCode}, found ${target.versionCode}."
                    )
                }
            }
        }

        // DFS topological sort with cycle detection
        val visiting = HashSet<String>()
        val visited = HashSet<String>()
        val ordered = ArrayList<AsaModulePayload>(modules.size)

        fun dfs(id: String) {
            if (id in visited) return
            if (!visiting.add(id)) {
                throw ModuleDependencyException("Circular module dependency detected involving '$id'.")
            }
            val mod = byId[id] ?: return
            for (dep in mod.dependencies) {
                if (dep.moduleId in byId) dfs(dep.moduleId)
            }
            visiting.remove(id)
            visited.add(id)
            ordered.add(mod)
        }

        for (m in modules) dfs(m.moduleId)
        return ordered
    }
}
