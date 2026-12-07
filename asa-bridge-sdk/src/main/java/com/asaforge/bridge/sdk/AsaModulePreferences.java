/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

/**
 * Namespaced per-module persistent key-value store backed by atomic JSON storage inside the target app's
 * private filesDir. Automatically used by Declarative Overlay SDK v2 to persist control state across restarts.
 */
public interface AsaModulePreferences {
    boolean getBoolean(String key, boolean defaultValue);
    boolean putBoolean(String key, boolean value);

    double getDouble(String key, double defaultValue);
    boolean putDouble(String key, double value);

    String getString(String key, String defaultValue);
    boolean putString(String key, String value);

    boolean contains(String key);
    boolean remove(String key);
    boolean clear();

    String exportJson();
    boolean importJson(String json);
}
