/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;
import android.util.Log;

import com.asaforge.bridge.sdk.AsaApiVersion;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Coordinates multi-module AsaBridge initialization strictly AFTER Application.attachBaseContext()
 * so Application.getAssets()/getFilesDir()/getPackageManager() are guaranteed ready.
 *
 * Isolation boundary: try/catch isolates managed JVM exceptions per module (marking FAILED),
 * whereas native POSIX signals (SIGSEGV/SIGABRT) in C/C++ code cannot be caught in Java.
 */
public final class AsaRuntimeCoordinator {
    private static final String TAG = "AsaBridge_Runtime";
    private static final String RUNTIME_CONFIG_PATH = "asaforge/runtime-config.json";

    public static final class ModuleTelemetry {
        public final String moduleId;
        public final String name;
        public final String version;
        public final String state; // ACTIVE or FAILED
        public final boolean contextReadyAtInit;
        public final String summary;
        public final String error;

        public ModuleTelemetry(
            String moduleId,
            String name,
            String version,
            String state,
            boolean contextReadyAtInit,
            String summary,
            String error
        ) {
            this.moduleId = moduleId;
            this.name = name;
            this.version = version;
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
    private static final List<ModuleTelemetry> telemetryList = new ArrayList<>();
    private static final List<ActiveBinding> activeBindings = new ArrayList<>();

    private AsaRuntimeCoordinator() {}

    public static boolean isInitialized() {
        return initialized;
    }

    public static String getDelegateFactoryName() {
        return delegateFactoryName;
    }

    public static String getRawConfigJson() {
        return rawConfigJson;
    }

    public static synchronized List<ModuleTelemetry> getTelemetrySnapshot() {
        return Collections.unmodifiableList(new ArrayList<>(telemetryList));
    }

    /**
     * Safe idempotent initialization. Returns immediately if Application baseContext is not yet attached.
     */
    public static synchronized void ensureInitialized(Application app, ClassLoader classLoader) {
        if (initialized || app == null) return;
        if (app.getBaseContext() == null) {
            // Defer until Application.attachBaseContext() completes
            return;
        }
        initialized = true;

        try {
            rawConfigJson = readAssetText(app, RUNTIME_CONFIG_PATH);
            if (rawConfigJson == null) {
                Log.w(TAG, "No assets/" + RUNTIME_CONFIG_PATH + " found; skipping module init.");
                return;
            }
            JSONObject root = new JSONObject(rawConfigJson);
            delegateFactoryName = root.optString("delegateFactory", "");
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
                    activeBindings.add(new ActiveBinding(entry, ctx));
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, "ACTIVE", contextReady, summary, ""
                    ));
                    Log.i(TAG, "Module ACTIVE: " + moduleId + " v" + version + " -> " + summary);
                } catch (Throwable t) {
                    String err = t.getClass().getSimpleName() + ": " + t.getMessage();
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, "FAILED", contextReady, "failed", err
                    ));
                    Log.e(TAG, "Module FAILED (managed JVM exception): " + moduleId + " -> " + err, t);
                }
            }
        } catch (Throwable fatalCfg) {
            Log.e(TAG, "Failed to parse AsaBridge runtime-config.json", fatalCfg);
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
    }

    public static void dispatchActivityDestroyed(Activity activity) {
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
        };
    }

    private static String readAssetText(Application app, String assetPath) {
        try (InputStream is = app.getAssets().open(assetPath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public static Application.ActivityLifecycleCallbacks createLifecycleForwarder(final ClassLoader cl) {
        return new Application.ActivityLifecycleCallbacks() {
            @Override
            public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
                ensureInitialized(activity.getApplication(), cl);
                dispatchActivityCreated(activity);
            }
            @Override public void onActivityStarted(Activity activity) {}
            @Override public void onActivityResumed(Activity activity) {}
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
