/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;
import android.util.Log;

import com.asaforge.bridge.runtime.overlay.AsaDeclarativeOverlayHost;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaCommandCallback;
import com.asaforge.bridge.sdk.AsaHostCapability;
import com.asaforge.bridge.sdk.AsaHostInfo;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Coordinates multi-module AsaBridge initialization strictly AFTER Application.attachBaseContext().
 * - Supplies each module its own per-module negotiatedApiVersion via getAsaApiVersion() (Revision #4).
 * - Strictly separates runtime initialization (onModuleInit) from host-ready lifecycle (onHostReady / onHostDetached) (Revision #6).
 * - Registers per-module capability bitmasks with libasa_bridge_native.so when present.
 * - Managed JVM exceptions are isolated per module; native POSIX signals (SIGSEGV/SIGABRT) cannot be caught by Java try/catch.
 */
public final class AsaRuntimeCoordinator {
    private static final String TAG = "AsaBridge_Runtime";
    private static final String RUNTIME_CONFIG_PATH = "asaforge/runtime-config.json";

    public static final class ModuleTelemetry {
        public final String moduleId;
        public final String name;
        public final String version;
        public final int negotiatedApiVersion;
        public final String state; // ACTIVE or FAILED
        public final boolean contextReadyAtInit;
        public final String summary;
        public final String error;

        public ModuleTelemetry(
            String moduleId,
            String name,
            String version,
            int negotiatedApiVersion,
            String state,
            boolean contextReadyAtInit,
            String summary,
            String error
        ) {
            this.moduleId = moduleId;
            this.name = name;
            this.version = version;
            this.negotiatedApiVersion = negotiatedApiVersion;
            this.state = state;
            this.contextReadyAtInit = contextReadyAtInit;
            this.summary = summary;
            this.error = error;
        }
    }

    private static final class ActiveBinding {
        final AsaModuleEntry entry;
        final AsaBridgeContext context;

        ActiveBinding(AsaModuleEntry entry, AsaBridgeContext context) {
            this.entry = entry;
            this.context = context;
        }
    }

    private static volatile boolean initialized = false;
    private static volatile String delegateFactoryName = "";
    private static volatile String rawConfigJson = "";
    private static volatile AsaHostInfo currentHostInfo = null;
    private static final List<ModuleTelemetry> telemetryList = new ArrayList<>();
    private static final List<ActiveBinding> activeBindings = new ArrayList<>();
    private static final ConcurrentHashMap<Long, AsaCommandCallback> pendingCallbacks = new ConcurrentHashMap<>();

    private AsaRuntimeCoordinator() {}

    public static boolean isInitialized() { return initialized; }
    public static String getDelegateFactoryName() { return delegateFactoryName; }
    public static String getDelegateResolutionSource() { return AsaBridgeComponentFactory.getLastResolutionSource(); }
    public static String getRawConfigJson() { return rawConfigJson; }
    public static String getNativeQueueStatsJson() {
        return AsaNativeBridge.isAvailable() ? AsaNativeBridge.nativeGetStatsJson() : "{}";
    }

    public static synchronized List<ModuleTelemetry> getTelemetrySnapshot() {
        List<ModuleTelemetry> refreshed = new ArrayList<>(telemetryList.size());
        for (ModuleTelemetry t : telemetryList) {
            if ("ACTIVE".equals(t.state)) {
                String liveSummary = t.summary;
                for (ActiveBinding b : activeBindings) {
                    if (t.moduleId.equals(b.context.getModuleId())) {
                        try {
                            String s = b.entry.getDiagnosticSummary();
                            if (s != null) liveSummary = s;
                        } catch (Throwable ignored) {}
                        break;
                    }
                }
                refreshed.add(new ModuleTelemetry(
                    t.moduleId, t.name, t.version, t.negotiatedApiVersion,
                    t.state, t.contextReadyAtInit, liveSummary, t.error
                ));
            } else {
                refreshed.add(t);
            }
        }
        return Collections.unmodifiableList(refreshed);
    }

    public static synchronized void ensureInitialized(Application app, ClassLoader classLoader) {
        if (initialized || app == null) return;
        if (app.getBaseContext() == null) return;
        initialized = true;

        try {
            rawConfigJson = readAssetText(app, RUNTIME_CONFIG_PATH);
            if (rawConfigJson == null) {
                Log.w(TAG, "No assets/" + RUNTIME_CONFIG_PATH + " found; skipping module init.");
                return;
            }
            JSONObject root = new JSONObject(rawConfigJson);
            delegateFactoryName = root.optString("delegateFactory", "");

            // Load native bridge runtime only if target was packaged with bridgeNativeLibs
            JSONArray bridgeLibs = root.optJSONArray("bridgeNativeLibs");
            if (bridgeLibs != null && bridgeLibs.length() > 0) {
                AsaNativeBridge.ensureLoaded();
            }

            JSONArray modules = root.optJSONArray("modules");
            if (modules == null) return;

            for (int i = 0; i < modules.length(); i++) {
                JSONObject m = modules.getJSONObject(i);
                String moduleId = m.optString("moduleId", "unknown");
                String name = m.optString("name", moduleId);
                String version = m.optString("version", "0.0.0");
                int negotiatedApi = m.optInt("negotiatedApiVersion", 1);
                String entryClass = m.optString("entryClass", "");
                boolean contextReady = (app.getBaseContext() != null && app.getAssets() != null);

                long grantedCaps = AsaHostCapability.LOGGING | AsaHostCapability.CONFIG | AsaHostCapability.OVERLAY_UI;
                JSONArray reqCaps = m.optJSONArray("requestedCapabilities");
                if (reqCaps != null) {
                    for (int c = 0; c < reqCaps.length(); c++) {
                        grantedCaps |= AsaHostCapability.fromName(reqCaps.optString(c, ""));
                    }
                }
                if (AsaNativeBridge.isAvailable()) {
                    AsaNativeBridge.nativeRegisterModuleCaps(moduleId, grantedCaps);
                }

                AsaBridgeContext ctx = createContext(app, moduleId, version, negotiatedApi);
                try {
                    Class<?> cls = Class.forName(entryClass, true, classLoader);
                    Object obj = cls.getDeclaredConstructor().newInstance();
                    if (!(obj instanceof AsaModuleEntry)) {
                        throw new ClassCastException(entryClass + " does not implement AsaModuleEntry");
                    }
                    AsaModuleEntry entry = (AsaModuleEntry) obj;
                    entry.onModuleInit(ctx);
                    String summary = entry.getDiagnosticSummary();
                    ActiveBinding binding = new ActiveBinding(entry, ctx);
                    activeBindings.add(binding);
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, negotiatedApi, "ACTIVE", contextReady, summary, ""
                    ));
                    Log.i(TAG, "Module ACTIVE: " + moduleId + " v" + version + " (api=v" + negotiatedApi + ") -> " + summary);

                    // If native host already attached before this module finished init, deliver onHostReady now
                    if (currentHostInfo != null) {
                        try {
                            entry.onHostReady(currentHostInfo, ctx);
                        } catch (Throwable ht) {
                            Log.e(TAG, "onHostReady failed in " + moduleId, ht);
                        }
                    }
                } catch (Throwable t) {
                    String err = t.getClass().getSimpleName() + ": " + t.getMessage();
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, negotiatedApi, "FAILED", contextReady, "failed", err
                    ));
                    Log.e(TAG, "Module FAILED (managed JVM exception): " + moduleId + " -> " + err, t);
                }
            }
        } catch (Throwable fatalCfg) {
            Log.e(TAG, "Failed to parse AsaBridge runtime-config.json", fatalCfg);
        }
    }

    /** Called via JNI from libasa_bridge_native.so when native Lua/GL host attaches. */
    public static void onNativeHostReady(int apiVersion, int luaVersion, long capabilityFlags) {
        AsaHostInfo info = new AsaHostInfo(apiVersion, luaVersion, capabilityFlags, "NativeLuaHost");
        currentHostInfo = info;
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onHostReady(info, b.context);
            } catch (Throwable t) {
                Log.e(TAG, "onHostReady failed in " + b.context.getModuleId(), t);
            }
        }
    }

    /** Called via JNI from libasa_bridge_native.so when host detaches or resets. */
    public static void onNativeHostDetached() {
        currentHostInfo = null;
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onHostDetached();
            } catch (Throwable t) {
                Log.e(TAG, "onHostDetached failed in " + b.context.getModuleId(), t);
            }
        }
    }

    /** Called via JNI from libasa_bridge_native.so when a queued command finishes, times out, or is denied. */
    public static void onNativeCommandResult(long requestId, int statusCode, String resultJson) {
        AsaCommandCallback cb = pendingCallbacks.remove(requestId);
        if (cb != null) {
            try {
                cb.onCommandResult(requestId, statusCode, resultJson);
            } catch (Throwable t) {
                Log.e(TAG, "AsaCommandCallback failed for reqId=" + requestId, t);
            }
        }
    }

    public static void dispatchActivityCreated(Activity activity) {
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onActivityCreated(activity, b.context);
            } catch (Throwable t) {
                Log.e(TAG, "onActivityCreated failed in " + b.context.getModuleId(), t);
            }
        }
        if (AsaDeclarativeOverlayHost.hasRegisteredPanels()) {
            AsaDeclarativeOverlayHost.attachToActivity(activity);
        }
    }

    public static void dispatchActivityDestroyed(Activity activity) {
        AsaDeclarativeOverlayHost.detachFromActivity(activity);
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onActivityDestroyed(activity);
            } catch (Throwable t) {
                Log.e(TAG, "onActivityDestroyed failed in " + b.context.getModuleId(), t);
            }
        }
    }

    private static AsaBridgeContext createContext(
        final Application app,
        final String moduleId,
        final String moduleVersion,
        final int negotiatedApiVersion
    ) {
        return new AsaBridgeContext() {
            @Override public int getAsaApiVersion() { return negotiatedApiVersion; }
            @Override public String getModuleId() { return moduleId; }
            @Override public String getModuleVersion() { return moduleVersion; }
            @Override public String getTargetPackageName() { return app.getPackageName(); }
            @Override public Application getApplication() { return app; }

            @Override
            public String readDefaultConfigJson() {
                return readAssetText(app, "asaforge/modules/" + moduleId + "/defaults.json");
            }

            @Override
            public boolean loadNativeLibrary(String libBaseName) {
                try {
                    System.loadLibrary(libBaseName);
                    return true;
                } catch (Throwable t) {
                    Log.e(TAG, "loadNativeLibrary(" + libBaseName + ") failed for " + moduleId, t);
                    return false;
                }
            }

            @Override public void logInfo(String message) { Log.i("AsaMod_" + moduleId, message); }
            @Override public void logError(String message, Throwable error) { Log.e("AsaMod_" + moduleId, message, error); }

            @Override
            public long getHostCapabilities() {
                return AsaNativeBridge.isAvailable() ? AsaNativeBridge.nativeGetCapabilities() : 0L;
            }

            @Override
            public byte[] readModuleAsset(String relativePath) {
                if (relativePath == null || relativePath.contains("..")) return null;
                return readAssetBytes(app, "asaforge/modules/" + moduleId + "/assets/" + relativePath);
            }

            @Override
            public String readModuleLuaScript(String relativePath) {
                if (relativePath == null || relativePath.contains("..")) return null;
                return readAssetText(app, "asaforge/modules/" + moduleId + "/lua/" + relativePath);
            }

            @Override
            public long dispatchHostCommand(String command, String payloadJson, AsaCommandCallback callback) {
                if (!AsaNativeBridge.isAvailable()) return -2L;
                long reqId = AsaNativeBridge.nativeEnqueueCommand(moduleId, command, payloadJson, 5000);
                if (reqId > 0 && callback != null) {
                    pendingCallbacks.put(reqId, callback);
                }
                return reqId;
            }

            @Override
            public boolean cancelHostCommand(long requestId) {
                if (!AsaNativeBridge.isAvailable()) return false;
                pendingCallbacks.remove(requestId);
                return AsaNativeBridge.nativeCancelCommand(requestId);
            }

            @Override
            public boolean registerDeclarativeOverlay(String overlaySchemaJson) {
                return AsaDeclarativeOverlayHost.registerSchema(moduleId, overlaySchemaJson, this);
            }

            @Override
            public boolean registerNativeModule(String libBaseName) {
                if (!AsaNativeBridge.isAvailable() || libBaseName == null) return false;
                String soFile = libBaseName.startsWith("lib") ? libBaseName : ("lib" + libBaseName + ".so");
                String cfg = readDefaultConfigJson();
                return AsaNativeBridge.nativeLoadModuleSo(moduleId, soFile, cfg != null ? cfg : "{}") == 0;
            }

            @Override
            public boolean registerLuaModuleScript(String scriptName, String luaSourceUtf8) {
                if (!AsaNativeBridge.isAvailable() || scriptName == null || luaSourceUtf8 == null) return false;
                return AsaNativeBridge.nativeLoadLuaScript(moduleId, scriptName, luaSourceUtf8) == 0;
            }
        };
    }

    private static byte[] readAssetBytes(Application app, String assetPath) {
        try (InputStream is = app.getAssets().open(assetPath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String readAssetText(Application app, String assetPath) {
        byte[] bytes = readAssetBytes(app, assetPath);
        return bytes != null ? new String(bytes, StandardCharsets.UTF_8) : null;
    }

    public static Application.ActivityLifecycleCallbacks createLifecycleForwarder(final ClassLoader cl) {
        return new Application.ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                ensureInitialized(activity.getApplication(), cl);
                dispatchActivityCreated(activity);
            }
            @Override public void onActivityStarted(Activity activity) {}
            @Override
            public void onActivityResumed(Activity activity) {
                if (AsaDeclarativeOverlayHost.hasRegisteredPanels()) {
                    AsaDeclarativeOverlayHost.ensureAttached(activity);
                }
            }
            @Override public void onActivityPaused(Activity activity) {}
            @Override public void onActivityStopped(Activity activity) {}
            @Override public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}
            @Override
            public void onActivityDestroyed(Activity activity) {
                dispatchActivityDestroyed(activity);
            }
        };
    }
}
