/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.util.Log;

/**
 * Target-process JNI bridge to libasa_bridge_native.so (never loaded in AsaLauncher!).
 * Captures explicit error diagnostics if loading fails (e.g. UnsatisfiedLinkError, missing DT_NEEDED,
 * or 16 KB alignment failure) instead of swallowing errors silently.
 */
public final class AsaNativeBridge {
    private static final String TAG = "AsaBridge_Native";
    private static volatile boolean loaded = false;
    private static volatile boolean loadAttempted = false;
    private static volatile String lastLoadError = "";
    private static volatile Throwable lastLoadThrowable = null;

    private AsaNativeBridge() {}

    public static synchronized boolean ensureLoaded() {
        if (loaded) return true;
        loadAttempted = true;
        try {
            System.loadLibrary("asa_bridge_native");
            nativeBindCoordinator(AsaRuntimeCoordinator.class);
            loaded = true;
            lastLoadError = "";
            lastLoadThrowable = null;
            safeLogInfo("libasa_bridge_native.so loaded and bound cleanly.");
            return true;
        } catch (Throwable t) {
            loaded = false;
            lastLoadThrowable = t;
            lastLoadError = t.getClass().getSimpleName() + ": " + t.getMessage();
            safeLogError("Failed to load libasa_bridge_native.so: " + lastLoadError, t);
            return false;
        }
    }

    public static boolean isAvailable() {
        return loaded;
    }

    public static boolean wasLoadAttempted() {
        return loadAttempted;
    }

    public static String getLastLoadError() {
        return lastLoadError;
    }

    public static Throwable getLastLoadThrowable() {
        return lastLoadThrowable;
    }

    public static synchronized void resetForTesting() {
        loaded = false;
        loadAttempted = false;
        lastLoadError = "";
        lastLoadThrowable = null;
    }

    private static void safeLogInfo(String msg) {
        try { Log.i(TAG, msg); } catch (Throwable ignored) {}
    }

    private static void safeLogError(String msg, Throwable t) {
        try { Log.e(TAG, msg, t); } catch (Throwable ignored) {}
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
