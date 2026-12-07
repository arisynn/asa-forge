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
import java.util.List;

import static org.junit.Assert.*;

public class SafeModeGuardTest {

    @Test
    public void quarantinesFaultyModuleIdentifiesCauseAllowsSelectiveReenableAndPreservesPrefs() throws Exception {
        File root = Files.createTempDirectory("asa_safemode_recovery_test").toFile();
        File safeDir = new File(root, "safemode");
        File prefsDir = new File(root, "prefs");
        prefsDir.mkdirs();

        // Simulate saved module preferences & host app data that MUST NEVER be deleted by Safe Mode!
        File modAPrefsFile = new File(prefsDir, "com.asaforge.mod.crashy_a.json");
        FileBackedModulePreferences prefsA = new FileBackedModulePreferences(modAPrefsFile);
        prefsA.putBoolean("auto_regen", true);
        prefsA.putDouble("hp_slider", 85.0);
        String originalPrefsSnapshot = new String(Files.readAllBytes(modAPrefsFile.toPath()), StandardCharsets.UTF_8);

        try {
            SafeModeGuard guard = new SafeModeGuard(safeDir);
            String modA = "com.asaforge.mod.crashy_a";
            String modB = "com.asaforge.mod.crashy_b";
            String healthy = "com.asaforge.mod.healthy";

            // Boot 1: modA & modB crash with distinct errors; healthy succeeds
            assertTrue(guard.beginBoot(modA));
            guard.recordFailure(modA, "NullPointerException: null hook target");
            assertTrue(guard.beginBoot(modB));
            guard.recordFailure(modB, "UnsatisfiedLinkError: missing symbol");
            assertTrue(guard.beginBoot(healthy));
            guard.markHealthy(healthy);
            assertFalse(guard.isQuarantined(modA));
            assertFalse(guard.isQuarantined(healthy));

            // Boot 2: modA & modB hit threshold 2 -> quarantined; healthy stays clean
            assertTrue(guard.beginBoot(modA));
            assertTrue(guard.isQuarantined(modA));
            assertTrue(guard.beginBoot(modB));
            assertTrue(guard.isQuarantined(modB));
            assertTrue(guard.beginBoot(healthy));
            guard.markHealthy(healthy);

            // Boot 3: modA & modB auto-quarantined, faulty module IDs + lastError accurately identified
            assertFalse(guard.beginBoot(modA));
            assertFalse(guard.beginBoot(modB));
            List<SafeModeGuard.ModuleSafeState> quarantined = guard.listQuarantinedStates();
            assertEquals(2, quarantined.size());

            SafeModeGuard.ModuleSafeState stA = guard.getModuleState(modA);
            assertTrue(stA.quarantined);
            assertEquals(2, stA.uncleanBootCount);
            assertTrue(stA.lastError.contains("NullPointerException"));

            // Selective re-enable of modA ONLY leaves modB quarantined
            guard.reenableModule(modA);
            assertFalse(guard.isQuarantined(modA));
            assertTrue(guard.isQuarantined(modB));
            assertTrue(guard.beginBoot(modA));
            guard.markHealthy(modA);
            assertFalse(guard.isQuarantined(modA));

            // Global resetAll clears modB
            guard.resetAll();
            assertFalse(guard.isQuarantined(modB));
            assertTrue(guard.listQuarantinedStates().isEmpty());

            // Verify saved module preferences were 100% preserved untouched!
            String afterRecoveryPrefs = new String(Files.readAllBytes(modAPrefsFile.toPath()), StandardCharsets.UTF_8);
            assertEquals(originalPrefsSnapshot, afterRecoveryPrefs);
            assertTrue(new FileBackedModulePreferences(modAPrefsFile).getBoolean("auto_regen", false));

            // Legacy plain-integer .boot backward compatibility check
            File legacyBoot = new File(safeDir, "com.asaforge.mod.legacy.boot");
            try (FileOutputStream fos = new FileOutputStream(legacyBoot)) {
                fos.write("2".getBytes(StandardCharsets.UTF_8));
            }
            assertTrue(guard.isQuarantined("com.asaforge.mod.legacy"));
            guard.reenableModule("com.asaforge.mod.legacy");
            assertFalse(guard.isQuarantined("com.asaforge.mod.legacy"));
        } finally {
            deleteRec(root);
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
