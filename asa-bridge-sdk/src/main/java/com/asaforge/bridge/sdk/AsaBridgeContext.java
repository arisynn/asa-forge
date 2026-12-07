/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

import android.app.Application;

/**
 * Runtime context supplied to external Asa Forge modules inside authorized sandbox hosts.
 * - API v1 methods are unchanged for binary backward compatibility.
 * - getAsaApiVersion() returns the module's negotiated API version (1 for v1 modules, 2 for v2 modules).
 * - API v2 extensions are Java default methods.
 */
public interface AsaBridgeContext {
    // === API v1 ===
    int getAsaApiVersion();
    String getModuleId();
    String getModuleVersion();
    String getTargetPackageName();
    Application getApplication();
    String readDefaultConfigJson();
    boolean loadNativeLibrary(String libBaseName);
    void logInfo(String message);
    void logError(String message, Throwable error);

    // === API v2 (default methods for v1 compatibility) ===
    default long getHostCapabilities() { return 0L; }

    default byte[] readModuleAsset(String relativePath) { return null; }

    default String readModuleLuaScript(String relativePath) { return null; }

    default long dispatchHostCommand(String command, String payloadJson, AsaCommandCallback callback) {
        return -1L;
    }

    default boolean cancelHostCommand(long requestId) { return false; }

    default boolean registerDeclarativeOverlay(String overlaySchemaJson) { return false; }

    default boolean registerNativeModule(String libBaseName) { return false; }

    default boolean registerLuaModuleScript(String scriptName, String luaSourceUtf8) { return false; }

    // === API v3 (default methods for v1 & v2 compatibility) ===
    default AsaModulePreferences getPreferences() { return null; }

    default String getRuntimeDiagnosticsJson() { return "{}"; }

    default boolean isSafeModeActive() { return false; }

    /** Minimizes the official AF floating menu back to the floating AF logo button. */
    default void dismissFloatingMenu() {}
}
