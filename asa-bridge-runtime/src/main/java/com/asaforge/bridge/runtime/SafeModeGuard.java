/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Crash-Loop Safe-Mode Guard & Per-Module Recovery Store.
 *
 * Guarantees:
 * - Before initializing a module, beginBoot(moduleId) atomically increments its persisted unclean-boot counter.
 * - Managed init/lifecycle exceptions record their exact fault summary via recordFailure(moduleId, reason).
 * - If a module fails to reach steady state twice in a row (uncleanBootCount >= QUARANTINE_THRESHOLD),
 *   subsequent launches quarantine ONLY that faulty module (QUARANTINED_SAFE_MODE) so the host app and
 *   healthy modules keep booting cleanly.
 * - Users can inspect exact faulty module IDs + lastError and selectively re-enable a single module
 *   (reenableModule) or all modules (resetAll) WITHOUT touching module preferences or host app data.
 */
public final class SafeModeGuard {
    public static final int QUARANTINE_THRESHOLD = 2;

    public static final class ModuleSafeState {
        public final String moduleId;
        public final int uncleanBootCount;
        public final boolean quarantined;
        public final String lastError;
        public final long lastTimestampMs;

        public ModuleSafeState(
            String moduleId,
            int uncleanBootCount,
            boolean quarantined,
            String lastError,
            long lastTimestampMs
        ) {
            this.moduleId = moduleId;
            this.uncleanBootCount = uncleanBootCount;
            this.quarantined = quarantined;
            this.lastError = lastError == null ? "" : lastError;
            this.lastTimestampMs = lastTimestampMs;
        }
    }

    private final File stateDir;

    public SafeModeGuard(File stateDir) {
        this.stateDir = stateDir;
    }

    private File markerFile(String moduleId) {
        String safe = moduleId.replaceAll("[^a-zA-Z0-9._-]", "_");
        return new File(stateDir, safe + ".boot");
    }

    private synchronized ModuleSafeState readStateFile(File f, String fallbackModuleId) {
        if (f == null || !f.exists() || !f.isFile()) {
            return new ModuleSafeState(fallbackModuleId, 0, false, "", 0L);
        }
        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[4096];
            int n = fis.read(buf);
            if (n <= 0) return new ModuleSafeState(fallbackModuleId, 0, false, "", 0L);
            String raw = new String(buf, 0, n, StandardCharsets.UTF_8).trim();
            if (raw.startsWith("{")) {
                JSONObject obj = new JSONObject(raw);
                String id = obj.optString("moduleId", fallbackModuleId);
                int count = obj.optInt("count", 0);
                String err = obj.optString("lastError", "");
                long ts = obj.optLong("lastTimestampMs", 0L);
                return new ModuleSafeState(id, count, count >= QUARANTINE_THRESHOLD, err, ts);
            } else {
                // Backward compatibility with legacy plain-integer .boot marker files
                int count = Integer.parseInt(raw);
                return new ModuleSafeState(fallbackModuleId, count, count >= QUARANTINE_THRESHOLD, "", f.lastModified());
            }
        } catch (Throwable ignored) {
            return new ModuleSafeState(fallbackModuleId, 0, false, "", 0L);
        }
    }

    private synchronized void writeState(String moduleId, int count, String lastError) {
        try {
            if (!stateDir.exists()) stateDir.mkdirs();
            File target = markerFile(moduleId);
            if (count <= 0) {
                if (target.exists()) target.delete();
                return;
            }
            JSONObject obj = new JSONObject();
            obj.put("moduleId", moduleId);
            obj.put("count", count);
            obj.put("lastError", lastError == null ? "" : lastError);
            obj.put("lastTimestampMs", System.currentTimeMillis());
            byte[] payload = obj.toString().getBytes(StandardCharsets.UTF_8);

            File tmp = new File(stateDir, target.getName() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(payload);
                fos.getFD().sync();
            }
            if (!tmp.renameTo(target)) {
                try (FileOutputStream fos = new FileOutputStream(target)) {
                    fos.write(payload);
                    fos.getFD().sync();
                }
                tmp.delete();
            }
        } catch (Throwable ignored) {}
    }

    public synchronized ModuleSafeState getModuleState(String moduleId) {
        return readStateFile(markerFile(moduleId), moduleId);
    }

    public synchronized boolean isQuarantined(String moduleId) {
        return getModuleState(moduleId).quarantined;
    }

    /**
     * Records startup attempt BEFORE module code runs.
     * @return true if module is allowed to boot, false if quarantined in Safe Mode.
     */
    public synchronized boolean beginBoot(String moduleId) {
        ModuleSafeState st = getModuleState(moduleId);
        if (st.uncleanBootCount >= QUARANTINE_THRESHOLD) {
            return false;
        }
        writeState(moduleId, st.uncleanBootCount + 1, st.lastError);
        return true;
    }

    /**
     * Records the exact failure reason (e.g. managed exception during onModuleInit / Activity lifecycle)
     * so Safe Mode Recovery UI can identify the faulty module and its cause accurately.
     */
    public synchronized void recordFailure(String moduleId, String reason) {
        ModuleSafeState st = getModuleState(moduleId);
        int count = Math.max(1, st.uncleanBootCount);
        String cleanReason = (reason == null) ? "" : (reason.length() > 300 ? reason.substring(0, 300) : reason);
        writeState(moduleId, count, cleanReason);
    }

    public synchronized void markHealthy(String moduleId) {
        if (!isQuarantined(moduleId)) {
            writeState(moduleId, 0, "");
        }
    }

    /**
     * Selectively re-enables a single quarantined module for the next launch without touching
     * any module preferences or host app data.
     */
    public synchronized void reenableModule(String moduleId) {
        writeState(moduleId, 0, "");
    }

    public synchronized void resetModule(String moduleId) {
        reenableModule(moduleId);
    }

    public synchronized void resetAll() {
        File[] files = stateDir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (f.isFile() && (f.getName().endsWith(".boot") || f.getName().endsWith(".boot.tmp"))) {
                f.delete();
            }
        }
    }

    public synchronized List<ModuleSafeState> listQuarantinedStates() {
        List<ModuleSafeState> out = new ArrayList<>();
        File[] files = stateDir.listFiles();
        if (files == null) return out;
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(".boot")) {
                String fallback = f.getName().substring(0, f.getName().length() - 5);
                ModuleSafeState st = readStateFile(f, fallback);
                if (st.quarantined) {
                    out.add(st);
                }
            }
        }
        return out;
    }

    public synchronized List<String> listQuarantinedModules() {
        List<String> out = new ArrayList<>();
        for (ModuleSafeState st : listQuarantinedStates()) {
            out.add(st.moduleId);
        }
        return out;
    }
}
