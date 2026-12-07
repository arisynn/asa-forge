/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.*;

public class SafeModeGuardTest {

    @Test
    public void quarantinesModuleAfterTwoConsecutiveUncleanBootsAndAllowsCleanReset() throws Exception {
        File dir = Files.createTempDirectory("asa_safemode_test").toFile();
        try {
            SafeModeGuard guard = new SafeModeGuard(dir);
            String mod = "com.asaforge.mod.crashy";

            // Boot 1: allowed, then simulates crash (no markHealthy)
            assertTrue(guard.beginBoot(mod));
            assertFalse(guard.isQuarantined(mod));

            // Boot 2: still retries once, then crashes again -> hits threshold 2
            assertTrue(guard.beginBoot(mod));
            assertTrue(guard.isQuarantined(mod));

            // Boot 3: automatically quarantined in Safe Mode!
            assertFalse(guard.beginBoot(mod));
            assertTrue(guard.listQuarantinedModules().contains(mod));

            // Manual Safe-Mode reset restores normal booting
            guard.resetModule(mod);
            assertFalse(guard.isQuarantined(mod));
            assertTrue(guard.beginBoot(mod));
            guard.markHealthy(mod);
            assertFalse(guard.isQuarantined(mod));
            assertTrue(guard.beginBoot(mod));
            guard.markHealthy(mod);
            assertFalse(guard.isQuarantined(mod));
        } finally {
            File[] kids = dir.listFiles();
            if (kids != null) for (File k : kids) k.delete();
            dir.delete();
        }
    }
}
