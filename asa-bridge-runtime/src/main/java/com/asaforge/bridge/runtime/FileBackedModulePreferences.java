/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import com.asaforge.bridge.sdk.AsaModulePreferences;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Atomic, size-capped (256 KB), corrupt-JSON-resilient persistent preferences store per module.
 */
public final class FileBackedModulePreferences implements AsaModulePreferences {
    public static final int MAX_JSON_BYTES = 256 * 1024;

    private final File file;
    private JSONObject data;

    public FileBackedModulePreferences(File file) {
        this.file = file;
        this.data = loadOrEmpty(file);
    }

    private static JSONObject loadOrEmpty(File f) {
        if (f == null || !f.exists() || !f.isFile()) return new JSONObject();
        try (FileInputStream fis = new FileInputStream(f);
             ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            int total = 0;
            while ((n = fis.read(buf)) > 0) {
                total += n;
                if (total > MAX_JSON_BYTES) return new JSONObject();
                bos.write(buf, 0, n);
            }
            return new JSONObject(new String(bos.toByteArray(), StandardCharsets.UTF_8));
        } catch (Throwable ignored) {
            return new JSONObject();
        }
    }

    private boolean flushLocked() {
        try {
            byte[] bytes = data.toString().getBytes(StandardCharsets.UTF_8);
            if (bytes.length > MAX_JSON_BYTES) {
                return false;
            }
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) parent.mkdirs();
            File tmp = new File(parent, file.getName() + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(bytes);
                fos.getFD().sync();
            }
            if (!tmp.renameTo(file)) {
                // Fallback overwrite if rename across FS fails
                try (FileOutputStream fos = new FileOutputStream(file)) {
                    fos.write(bytes);
                    fos.getFD().sync();
                }
                tmp.delete();
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized boolean getBoolean(String key, boolean defaultValue) {
        if (key == null || !data.has(key)) return defaultValue;
        return data.optBoolean(key, defaultValue);
    }

    @Override
    public synchronized boolean putBoolean(String key, boolean value) {
        if (key == null || key.isEmpty()) return false;
        try {
            Object prev = data.opt(key);
            data.put(key, value);
            if (!flushLocked()) {
                restoreKey(key, prev);
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized double getDouble(String key, double defaultValue) {
        if (key == null || !data.has(key)) return defaultValue;
        double v = data.optDouble(key, defaultValue);
        return Double.isNaN(v) || Double.isInfinite(v) ? defaultValue : v;
    }

    @Override
    public synchronized boolean putDouble(String key, double value) {
        if (key == null || key.isEmpty() || Double.isNaN(value) || Double.isInfinite(value)) return false;
        try {
            Object prev = data.opt(key);
            data.put(key, value);
            if (!flushLocked()) {
                restoreKey(key, prev);
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized String getString(String key, String defaultValue) {
        if (key == null || !data.has(key)) return defaultValue;
        return data.optString(key, defaultValue);
    }

    @Override
    public synchronized boolean putString(String key, String value) {
        if (key == null || key.isEmpty() || value == null) return false;
        try {
            Object prev = data.opt(key);
            data.put(key, value);
            if (!flushLocked()) {
                restoreKey(key, prev);
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized boolean contains(String key) {
        return key != null && data.has(key);
    }

    @Override
    public synchronized boolean remove(String key) {
        if (key == null || !data.has(key)) return false;
        data.remove(key);
        return flushLocked();
    }

    @Override
    public synchronized boolean clear() {
        data = new JSONObject();
        return flushLocked();
    }

    @Override
    public synchronized String exportJson() {
        return data.toString();
    }

    @Override
    public synchronized boolean importJson(String json) {
        if (json == null) return false;
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_JSON_BYTES) return false;
        try {
            JSONObject parsed = new JSONObject(json);
            JSONObject prev = data;
            data = parsed;
            if (!flushLocked()) {
                data = prev;
                return false;
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private void restoreKey(String key, Object prev) {
        try {
            if (prev == null) data.remove(key);
            else data.put(key, prev);
        } catch (Throwable ignored) {}
    }
}
