/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.junit.Test;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.Assert.*;

public class FileBackedModulePreferencesTest {

    @Test
    public void persistsAndReloadsValuesAtomicallyAndRecoversFromCorruptJson() throws Exception {
        File dir = Files.createTempDirectory("asa_prefs_test").toFile();
        try {
            File f = new File(dir, "com.asaforge.mod.test.json");
            FileBackedModulePreferences p1 = new FileBackedModulePreferences(f);
            assertTrue(p1.putBoolean("auto_regen", true));
            assertTrue(p1.putDouble("sim_speed", 2.5));
            assertTrue(p1.putString("recipe", "forge_blade"));

            FileBackedModulePreferences p2 = new FileBackedModulePreferences(f);
            assertTrue(p2.getBoolean("auto_regen", false));
            assertEquals(2.5, p2.getDouble("sim_speed", 1.0), 0.0001);
            assertEquals("forge_blade", p2.getString("recipe", ""));

            // Rejects oversized payload (> 256 KB) without corrupting previous values
            StringBuilder huge = new StringBuilder();
            for (int i = 0; i < 300_000; i++) huge.append('A');
            assertFalse(p2.putString("blob", huge.toString()));
            assertEquals("forge_blade", p2.getString("recipe", ""));

            // Recovers gracefully if file on disk is corrupted
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write("{not valid json".getBytes(StandardCharsets.UTF_8));
            }
            FileBackedModulePreferences p3 = new FileBackedModulePreferences(f);
            assertFalse(p3.getBoolean("auto_regen", false));
            assertTrue(p3.putBoolean("recovered", true));
            assertTrue(p3.getBoolean("recovered", false));
        } finally {
            deleteRec(dir);
        }
    }

    private static void deleteRec(File f) {
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRec(k);
        }
        f.delete();
    }
}
