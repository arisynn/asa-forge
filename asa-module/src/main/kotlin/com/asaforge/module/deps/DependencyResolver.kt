/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.deps

import com.asaforge.module.model.AsaModulePayload

class ModuleDependencyException(message: String) : IllegalStateException(message)

/**
 * Resolves module load order via topological sort while detecting:
 * - Duplicate module IDs
 * - Missing required dependencies or insufficient dependency versionCode
 * - Circular dependencies
 * - Native library (.so) filename collisions across enabled modules
 */
object DependencyResolver {

    fun resolveLoadOrder(modules: List<AsaModulePayload>): List<AsaModulePayload> {
        val byId = LinkedHashMap<String, AsaModulePayload>()
        val nativeLibOwners = HashMap<String, String>()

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
