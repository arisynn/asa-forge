/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Crash-Loop Safe-Mode Guard for managed & native module startup resilience.
 *
 * How it works:
 * - Before initializing a module, beginBoot(moduleId) increments its persisted consecutive unclean-boot counter.
 * - Once the target app reaches steady state (or cleanly destroys its Activity), markHealthy(moduleId) resets
 *   the counter to 0.
 * - If a module crashes during startup twice in a row (uncleanBootCount >= QUARANTINE_THRESHOLD), subsequent
 *   launches automatically quarantine that module (QUARANTINED_SAFE_MODE) so the host app remains bootable!
 * - NOTE: Native SIGSEGV/SIGABRT still terminates the crashing process (cannot be caught by Java try/catch),
 *   but because the boot counter is flushed to disk BEFORE module execution, the NEXT launch recovers cleanly.
 */
public final class SafeModeGuard {
    public static final int QUARANTINE_THRESHOLD = 2;

    private final File stateDir;

    public SafeModeGuard(File stateDir) {
        this.stateDir = stateDir;
    }

    private File markerFile(String moduleId) {
        String safe = moduleId.replaceAll("[^a-zA-Z0-9._-]", "_");
        return new File(stateDir, safe + ".boot");
    }

    private synchronized int readCount(String moduleId) {
        File f = markerFile(moduleId);
        if (!f.exists() || !f.isFile()) return 0;
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[32];
            int n = fis.read(buf);
            if (n <= 0) return 0;
            return Integer.parseInt(new String(buf, 0, n, StandardCharsets.UTF_8).trim());
        } catch (Throwable ignored) {
            return 0;
        }
    }

    private synchronized void writeCount(String moduleId, int count) {
        try {
            if (!stateDir.exists()) stateDir.mkdirs();
            File f = markerFile(moduleId);
            if (count <= 0) {
                if (f.exists()) f.delete();
                return;
            }
            try (FileOutputStream fos = new FileOutputStream(f)) {
                fos.write(Integer.toString(count).getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
        } catch (Throwable ignored) {}
    }

    public synchronized boolean isQuarantined(String moduleId) {
        return readCount(moduleId) >= QUARANTINE_THRESHOLD;
    }

    /**
     * Records startup attempt BEFORE module code runs.
     * @return true if module is allowed to boot, false if quarantined in Safe Mode.
     */
    public synchronized boolean beginBoot(String moduleId) {
        int current = readCount(moduleId);
        if (current >= QUARANTINE_THRESHOLD) {
            return false;
        }
        writeCount(moduleId, current + 1);
        return true;
    }

    public synchronized void markHealthy(String moduleId) {
        if (!isQuarantined(moduleId)) {
            writeCount(moduleId, 0);
        }
    }

    public synchronized void resetModule(String moduleId) {
        writeCount(moduleId, 0);
    }

    public synchronized void resetAll() {
        File[] files = stateDir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".boot")) {
                f.delete();
            }
        }
    }

    public synchronized List<String> listQuarantinedModules() {
        List<String> out = new ArrayList<>();
        File[] files = stateDir.listFiles();
        if (files == null) return out;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".boot")) {
                String mod = f.getName().substring(0, f.getName().length() - 5);
                if (readCount(mod) >= QUARANTINE_THRESHOLD) {
                    out.add(mod);
                }
            }
        }
        return out;
    }
}
