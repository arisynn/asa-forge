/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module

import com.asaforge.module.registry.ModuleProfileStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class ModuleProfileStoreTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun savesReloadsAndDeletesPerTargetPresetProfiles() {
        val file = File(tempFolder.newFolder("profiles"), "module_profiles.json")
        val s1 = ModuleProfileStore(file)
        val saved = s1.saveProfile(
            name = "Full Lua Kit",
            targetPackage = "com.asaforge.sandbox.lua",
            enabledModules = mapOf("com.asaforge.mod.lua_forge_kit" to 100, "com.asaforge.mod.lua_vitality" to 100)
        )
        assertEquals(1, s1.listForTarget("com.asaforge.sandbox.lua").size)

        val s2 = ModuleProfileStore(file)
        val reloaded = s2.listForTarget("com.asaforge.sandbox.lua")
        assertEquals(1, reloaded.size)
        assertEquals("Full Lua Kit", reloaded.first().name)
        assertEquals(100, reloaded.first().enabledModules["com.asaforge.mod.lua_vitality"])

        assertTrue(s2.deleteProfile(saved.profileId))
        assertEquals(0, ModuleProfileStore(file).listForTarget("com.asaforge.sandbox.lua").size)
    }
}
