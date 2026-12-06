/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.util.Log;

/**
 * Target-process JNI bridge to libasa_bridge_native.so (never loaded in AsaLauncher!).
 * Gracefully degrades to unavailable=false on API v1 targets without native bridge injection.
 */
public final class AsaNativeBridge {
    private static final String TAG = "AsaBridge_Native";
    private static volatile boolean loaded = false;

    private AsaNativeBridge() {}

    public static synchronized boolean ensureLoaded() {
        if (loaded) return true;
        try {
            System.loadLibrary("asa_bridge_native");
            nativeBindCoordinator(AsaRuntimeCoordinator.class);
            loaded = true;
            Log.i(TAG, "libasa_bridge_native.so loaded and bound cleanly.");
            return true;
        } catch (Throwable t) {
            Log.i(TAG, "libasa_bridge_native.so not present in this target (" + t.getMessage() + ")");
            return false;
        }
    }

    public static boolean isAvailable() {
        return loaded;
    }

    public static native void nativeBindCoordinator(Class<?> coordinatorClass);
    public static native int nativeRegisterModuleCaps(String moduleId, long capabilities);
    public static native int nativeLoadModuleSo(String moduleId, String soName, String configJson);
    public static native int nativeLoadLuaScript(String moduleId, String scriptName, String sourceUtf8);
    public static native long nativeEnqueueCommand(String moduleId, String commandName, String payloadJson, int timeoutMs);
    public static native boolean nativeCancelCommand(long requestId);
    public static native long nativeGetCapabilities();
    public static native String nativeGetStatsJson();
    public static native void nativeShutdownAll();
}
