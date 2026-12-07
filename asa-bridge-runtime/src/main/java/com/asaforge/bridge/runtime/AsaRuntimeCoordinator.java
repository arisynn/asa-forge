/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.Application;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.asaforge.bridge.runtime.overlay.AsaDeclarativeOverlayHost;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaCommandCallback;
import com.asaforge.bridge.sdk.AsaHostCapability;
import com.asaforge.bridge.sdk.AsaHostInfo;
import com.asaforge.bridge.sdk.AsaModuleEntry;
import com.asaforge.bridge.sdk.AsaModulePreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Coordinates multi-module AsaBridge initialization strictly AFTER Application.attachBaseContext().
 * - Supplies each module its own per-module negotiatedApiVersion via getAsaApiVersion() (Revision #4).
 * - Supplies atomic per-module AsaModulePreferences (SDK v3) for persistent settings & Declarative Overlay v2.
 * - Enforces Crash-Loop Safe-Mode Guard (quarantines module after 2 consecutive unclean startup crashes).
 * - Writes structured runtime-diagnostics.json into target filesDir/asaforge/runtime-diagnostics.json.
 * - Strictly separates runtime initialization (onModuleInit) from host-ready lifecycle (onHostReady / onHostDetached).
 */
public final class AsaRuntimeCoordinator {
    private static final String TAG = "AsaBridge_Runtime";
    private static final String RUNTIME_CONFIG_PATH = "asaforge/runtime-config.json";
    private static final String DIAGNOSTICS_CONFIG_PATH = "asaforge/diagnostics-config.json";
    private static final long DEFAULT_HEALTHY_BOOT_DELAY_MS = 3000L;

    public static final class ModuleTelemetry {
        public final String moduleId;
        public final String name;
        public final String version;
        public final int negotiatedApiVersion;
        public final String state; // ACTIVE, FAILED, or QUARANTINED_SAFE_MODE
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
    private static volatile Application hostApp = null;
    private static volatile SafeModeGuard safeModeGuard = null;
    private static volatile String delegateFactoryName = "";
    private static volatile String rawConfigJson = "";
    private static volatile AsaHostInfo currentHostInfo = null;
    private static volatile boolean diagnosticsEnabled = true;
    private static volatile boolean verifyHashesOnBoot = true;
    private static volatile long healthyBootDelayMs = DEFAULT_HEALTHY_BOOT_DELAY_MS;
    private static volatile String configuredLauncherPackage = "com.asaforge.launcher";
    private static volatile int activityLifecycleEvents = 0;
    private static volatile PayloadIntegrityVerifier.IntegrityCheckResult lastIntegrityResult = null;
    private static final List<ModuleTelemetry> telemetryList = new ArrayList<>();
    private static final List<ActiveBinding> activeBindings = new ArrayList<>();
    private static final ConcurrentHashMap<Long, AsaCommandCallback> pendingCallbacks = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AsaModulePreferences> prefsByModule = new ConcurrentHashMap<>();
    private static final java.util.Set<String> failedModulesThisSession = Collections.newSetFromMap(new ConcurrentHashMap<String, Boolean>());
    private static volatile Handler mainHandler = null;
    private static volatile boolean startupCompleteRecorded = false;

    private static Handler getMainHandler() {
        Handler h = mainHandler;
        if (h == null) {
            Looper looper = Looper.getMainLooper();
            if (looper != null) {
                h = new Handler(looper);
                mainHandler = h;
            }
        }
        return h;
    }

    public static synchronized void resetForTesting() {
        initialized = false;
        hostApp = null;
        safeModeGuard = null;
        delegateFactoryName = "";
        rawConfigJson = "";
        currentHostInfo = null;
        diagnosticsEnabled = true;
        verifyHashesOnBoot = true;
        healthyBootDelayMs = DEFAULT_HEALTHY_BOOT_DELAY_MS;
        configuredLauncherPackage = "com.asaforge.launcher";
        activityLifecycleEvents = 0;
        lastIntegrityResult = null;
        startupCompleteRecorded = false;
        telemetryList.clear();
        activeBindings.clear();
        pendingCallbacks.clear();
        prefsByModule.clear();
        failedModulesThisSession.clear();
        AsaNativeBridge.resetForTesting();
        RuntimeStartupDiagnostics.resetForTesting();
    }

    private AsaRuntimeCoordinator() {}

    public static boolean isInitialized() { return initialized; }
    public static String getDelegateFactoryName() { return delegateFactoryName; }
    public static String getDelegateResolutionSource() { return AsaBridgeComponentFactory.getLastResolutionSource(); }
    public static String getRawConfigJson() { return rawConfigJson; }
    public static String getNativeQueueStatsJson() {
        return AsaNativeBridge.isAvailable() ? AsaNativeBridge.nativeGetStatsJson() : "{}";
    }
    public static boolean isNativeBridgeConnected() { return AsaNativeBridge.isAvailable(); }
    public static int getActivityLifecycleEvents() { return activityLifecycleEvents; }
    public static long getHealthyBootDelayMs() { return healthyBootDelayMs; }
    public static boolean isDiagnosticsEnabled() { return diagnosticsEnabled; }
    public static String getConfiguredLauncherPackage() { return configuredLauncherPackage; }

    public static PayloadIntegrityVerifier.IntegrityCheckResult getLastIntegrityResult() {
        return lastIntegrityResult;
    }

    public static PayloadIntegrityVerifier.IntegrityCheckResult verifyPayloadIntegrityNow() {
        PayloadIntegrityVerifier.IntegrityCheckResult res = PayloadIntegrityVerifier.verifyApplication(hostApp);
        lastIntegrityResult = res;
        persistDiagnosticsSnapshot();
        return res;
    }

    public static String getConnectionHealthSummary() {
        String jvm = initialized ? "JVM OK" : "JVM Init";
        String nat = AsaNativeBridge.isAvailable() ? "Native C++17 OK" : "Native N/A";
        String fac = (delegateFactoryName != null && !delegateFactoryName.isEmpty()) ? "Delegate OK" : "Default Factory";
        return jvm + " • " + nat + " • " + fac + " • Offline Local IPC";
    }

    public static boolean isSafeModeActive() {
        SafeModeGuard g = safeModeGuard;
        return g != null && !g.listQuarantinedModules().isEmpty();
    }

    public static List<SafeModeGuard.ModuleSafeState> listQuarantinedStates() {
        SafeModeGuard g = safeModeGuard;
        return g != null ? g.listQuarantinedStates() : Collections.<SafeModeGuard.ModuleSafeState>emptyList();
    }

    public static void reenableQuarantinedModule(String moduleId) {
        SafeModeGuard g = safeModeGuard;
        if (g != null && moduleId != null) {
            g.reenableModule(moduleId);
            persistDiagnosticsSnapshot();
        }
    }

    public static void resetSafeMode() {
        SafeModeGuard g = safeModeGuard;
        if (g != null) {
            g.resetAll();
            persistDiagnosticsSnapshot();
        }
    }

    public static String buildRuntimeDiagnosticsJson() {
        Application app = hostApp;
        SafeModeGuard g = safeModeGuard;
        return RuntimeDiagnosticsStore.buildJson(
            app != null ? app.getPackageName() : "",
            getDelegateResolutionSource(),
            delegateFactoryName,
            AsaNativeBridge.isAvailable(),
            getNativeQueueStatsJson(),
            g != null ? g.listQuarantinedModules() : Collections.<String>emptyList(),
            getTelemetrySnapshot(),
            lastIntegrityResult,
            activityLifecycleEvents,
            verifyHashesOnBoot,
            healthyBootDelayMs,
            configuredLauncherPackage
        );
    }

    private static void persistDiagnosticsSnapshot() {
        Application app = hostApp;
        if (app == null || !diagnosticsEnabled) return;
        File out = new File(app.getFilesDir(), "asaforge/runtime-diagnostics.json");
        RuntimeDiagnosticsStore.writeSnapshot(out, buildRuntimeDiagnosticsJson());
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
        hostApp = app;

        RuntimeStartupDiagnostics.recordStage(
            RuntimeStartupDiagnostics.Stage.CONTEXT_READY,
            "package=" + app.getPackageName() + " baseContextReady=true"
        );

        try {
            File asaRoot = new File(app.getFilesDir(), "asaforge");
            safeModeGuard = new SafeModeGuard(new File(asaRoot, "safemode"));
            AsaDeclarativeOverlayHost.setHostPreferences(
                new FileBackedModulePreferences(new File(asaRoot, "prefs/_asa_overlay_host.json"))
            );

            // Read optional diagnostics & launcher configuration (assets/asaforge/diagnostics-config.json)
            String diagCfgRaw = readAssetText(app, DIAGNOSTICS_CONFIG_PATH);
            if (diagCfgRaw != null && !diagCfgRaw.trim().isEmpty()) {
                try {
                    JSONObject dc = new JSONObject(diagCfgRaw);
                    diagnosticsEnabled = dc.optBoolean("diagnosticsEnabled", true);
                    verifyHashesOnBoot = dc.optBoolean("verifyPayloadHashesOnBoot", true);
                    long delay = dc.optLong("healthyBootDelayMs", DEFAULT_HEALTHY_BOOT_DELAY_MS);
                    healthyBootDelayMs = Math.max(1000L, Math.min(30000L, delay));
                    configuredLauncherPackage = dc.optString("launcherPackage", "com.asaforge.launcher");
                } catch (Throwable diagErr) {
                    Log.e(TAG, "Malformed assets/" + DIAGNOSTICS_CONFIG_PATH + "; using safe defaults", diagErr);
                }
            }

            if (verifyHashesOnBoot) {
                lastIntegrityResult = PayloadIntegrityVerifier.verifyApplication(app);
                Log.i(TAG, "Payload integrity check: " + lastIntegrityResult.status + " (" + lastIntegrityResult.summary + ")");
                if ("INTEGRITY_MISMATCH".equals(lastIntegrityResult.status) || "ERROR".equals(lastIntegrityResult.status)) {
                    Log.e(TAG, "Payload integrity warning: missing=" + lastIntegrityResult.missingEntries
                        + " mismatched=" + lastIntegrityResult.mismatchedEntries);
                }
            }

            rawConfigJson = readAssetText(app, RUNTIME_CONFIG_PATH);
            if (rawConfigJson == null || rawConfigJson.trim().isEmpty()) {
                Log.w(TAG, "No assets/" + RUNTIME_CONFIG_PATH + " found; skipping module init.");
                RuntimeStartupDiagnostics.recordStage(
                    RuntimeStartupDiagnostics.Stage.MODULE_INITIALIZED,
                    "0 modules (no runtime-config.json)"
                );
                return;
            }
            JSONObject root = new JSONObject(rawConfigJson);
            delegateFactoryName = root.optString("delegateFactory", "");
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.CONFIG_VALIDATED,
                "schemaVersion=" + root.optInt("schemaVersion", 1) + " api=v" + root.optInt("asaApiVersion", 1)
            );

            JSONArray bridgeLibs = root.optJSONArray("bridgeNativeLibs");
            if (bridgeLibs != null && bridgeLibs.length() > 0) {
                boolean nativeOk = AsaNativeBridge.ensureLoaded();
                if (nativeOk) {
                    RuntimeStartupDiagnostics.recordStage(
                        RuntimeStartupDiagnostics.Stage.NATIVE_BRIDGE_LOADED,
                        "libasa_bridge_native.so bound cleanly"
                    );
                } else {
                    RuntimeStartupDiagnostics.recordFailure(
                        RuntimeStartupDiagnostics.Stage.NATIVE_BRIDGE_LOADED,
                        "Declared bridgeNativeLibs failed to load: " + AsaNativeBridge.getLastLoadError(),
                        AsaNativeBridge.getLastLoadThrowable()
                    );
                }
            } else {
                RuntimeStartupDiagnostics.recordStage(
                    RuntimeStartupDiagnostics.Stage.NATIVE_BRIDGE_LOADED,
                    "not_required (pure JVM target)"
                );
            }

            JSONArray modules = root.optJSONArray("modules");
            if (modules == null) {
                RuntimeStartupDiagnostics.recordStage(
                    RuntimeStartupDiagnostics.Stage.MODULE_INITIALIZED,
                    "0 modules declared"
                );
                return;
            }

            int activeCount = 0;
            int failedCount = 0;
            for (int i = 0; i < modules.length(); i++) {
                JSONObject m = modules.getJSONObject(i);
                String moduleId = m.optString("moduleId", "unknown");
                String name = m.optString("name", moduleId);
                String version = m.optString("version", "0.0.0");
                int negotiatedApi = m.optInt("negotiatedApiVersion", 1);
                String entryClass = m.optString("entryClass", "");
                boolean contextReady = (app.getBaseContext() != null && app.getAssets() != null);

                // Crash-Loop Safe-Mode Guard: quarantine after 2 consecutive unclean startup crashes
                if (safeModeGuard != null && !safeModeGuard.beginBoot(moduleId)) {
                    SafeModeGuard.ModuleSafeState st = safeModeGuard.getModuleState(moduleId);
                    String faultDetail = (st.lastError != null && !st.lastError.isEmpty())
                        ? ("Quarantined after " + st.uncleanBootCount + " unclean boots. Last fault: " + st.lastError)
                        : ("Auto-quarantined after " + st.uncleanBootCount + " consecutive unclean boots (re-enable in AF Info tab)");
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, negotiatedApi, "QUARANTINED_SAFE_MODE", contextReady,
                        faultDetail,
                        st.lastError != null && !st.lastError.isEmpty() ? st.lastError : "SAFE_MODE_QUARANTINE"
                    ));
                    Log.w(TAG, "Module QUARANTINED_SAFE_MODE: " + moduleId + " (" + faultDetail + ")");
                    continue;
                }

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

                String safeFileName = moduleId.replaceAll("[^a-zA-Z0-9._-]", "_") + ".json";
                AsaModulePreferences modulePrefs = new FileBackedModulePreferences(new File(asaRoot, "prefs/" + safeFileName));
                prefsByModule.put(moduleId, modulePrefs);

                AsaBridgeContext ctx = createContext(app, moduleId, version, negotiatedApi, modulePrefs);
                try {
                    Class<?> cls = Class.forName(entryClass, true, classLoader);
                    Object obj = cls.getDeclaredConstructor().newInstance();
                    if (!(obj instanceof AsaModuleEntry)) {
                        throw new ClassCastException(entryClass + " does not implement AsaModuleEntry");
                    }
                    AsaModuleEntry entry = (AsaModuleEntry) obj;
                    entry.onModuleInit(ctx);
                    AsaDeclarativeOverlayHost.registerModuleEntry(moduleId, name, entry, ctx);
                    String summary = entry.getDiagnosticSummary();
                    ActiveBinding binding = new ActiveBinding(entry, ctx);
                    activeBindings.add(binding);
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, negotiatedApi, "ACTIVE", contextReady, summary, ""
                    ));
                    activeCount++;
                    Log.i(TAG, "Module ACTIVE: " + moduleId + " v" + version + " (api=v" + negotiatedApi + ") -> " + summary);

                    if (currentHostInfo != null) {
                        try {
                            entry.onHostReady(currentHostInfo, ctx);
                        } catch (Throwable ht) {
                            Log.e(TAG, "onHostReady failed in " + moduleId, ht);
                        }
                    }
                } catch (Throwable t) {
                    failedCount++;
                    failedModulesThisSession.add(moduleId);
                    String err = t.getClass().getSimpleName() + ": " + t.getMessage();
                    if (safeModeGuard != null) {
                        safeModeGuard.recordFailure(moduleId, "onModuleInit: " + err);
                    }
                    telemetryList.add(new ModuleTelemetry(
                        moduleId, name, version, negotiatedApi, "FAILED", contextReady, "failed", err
                    ));
                    RuntimeStartupDiagnostics.recordFailure(
                        RuntimeStartupDiagnostics.Stage.MODULE_INITIALIZED,
                        "Module '" + moduleId + "' failed during onModuleInit: " + err,
                        t
                    );
                    Log.e(TAG, "Module FAILED (managed JVM exception): " + moduleId + " -> " + err, t);
                }
            }
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.MODULE_INITIALIZED,
                "active=" + activeCount + " failed=" + failedCount
            );
        } catch (Throwable fatalCfg) {
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.CONFIG_VALIDATED,
                "Fatal error initializing AsaBridge runtime-config.json: " + fatalCfg.getMessage(),
                fatalCfg
            );
            Log.e(TAG, "Failed to parse AsaBridge runtime-config.json", fatalCfg);
        } finally {
            persistDiagnosticsSnapshot();
        }
    }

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
        persistDiagnosticsSnapshot();
    }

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
        persistDiagnosticsSnapshot();
    }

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
        activityLifecycleEvents++;
        RuntimeStartupDiagnostics.recordStage(
            RuntimeStartupDiagnostics.Stage.ACTIVITY_CREATED,
            "activity=" + (activity != null ? activity.getClass().getName() : "null")
        );
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onActivityCreated(activity, b.context);
            } catch (Throwable t) {
                failedModulesThisSession.add(b.context.getModuleId());
                if (safeModeGuard != null) {
                    safeModeGuard.recordFailure(b.context.getModuleId(), "onActivityCreated: " + t.getClass().getSimpleName() + ": " + t.getMessage());
                }
                RuntimeStartupDiagnostics.recordFailure(
                    RuntimeStartupDiagnostics.Stage.ACTIVITY_CREATED,
                    "onActivityCreated failed in " + b.context.getModuleId(),
                    t
                );
                Log.e(TAG, "onActivityCreated failed in " + b.context.getModuleId(), t);
            }
        }
        if (!copy.isEmpty() || AsaDeclarativeOverlayHost.hasRegisteredPanels() || isSafeModeActive()) {
            AsaDeclarativeOverlayHost.attachToActivity(activity);
        }
        persistDiagnosticsSnapshot();
    }

    public static void dispatchActivityResumed(Activity activity) {
        activityLifecycleEvents++;
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            try {
                b.entry.onActivityResumed(activity, b.context);
            } catch (Throwable t) {
                failedModulesThisSession.add(b.context.getModuleId());
                if (safeModeGuard != null) {
                    safeModeGuard.recordFailure(b.context.getModuleId(), "onActivityResumed: " + t.getClass().getSimpleName() + ": " + t.getMessage());
                }
                Log.e(TAG, "onActivityResumed failed in " + b.context.getModuleId(), t);
            }
        }
        if (!copy.isEmpty() || AsaDeclarativeOverlayHost.hasRegisteredPanels() || isSafeModeActive()) {
            AsaDeclarativeOverlayHost.ensureAttached(activity);
        }
        if (!startupCompleteRecorded) {
            startupCompleteRecorded = true;
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.STARTUP_COMPLETE,
                "activity=" + (activity != null ? activity.getClass().getName() : "null") + " activeModules=" + copy.size()
            );
            persistDiagnosticsSnapshot();
        }
        // Mark healthy modules after steady-state window (clears Safe-Mode boot counter ONLY for non-failing modules)
        Handler h = getMainHandler();
        if (h != null) {
            h.postDelayed(new Runnable() {
                @Override
                public void run() {
                    markAllActiveModulesHealthy();
                }
            }, healthyBootDelayMs);
        }
    }

    public static void dispatchActivityDestroyed(Activity activity) {
        // NOTE: Do NOT mark modules healthy in onActivityDestroyed — an early crash-destroy must keep Safe-Mode counter!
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

    private static void markAllActiveModulesHealthy() {
        SafeModeGuard g = safeModeGuard;
        if (g == null) return;
        List<ActiveBinding> copy;
        synchronized (AsaRuntimeCoordinator.class) {
            copy = new ArrayList<>(activeBindings);
        }
        for (ActiveBinding b : copy) {
            String modId = b.context.getModuleId();
            if (!failedModulesThisSession.contains(modId)) {
                g.markHealthy(modId);
            }
        }
    }

    private static AsaBridgeContext createContext(
        final Application app,
        final String moduleId,
        final String moduleVersion,
        final int negotiatedApiVersion,
        final AsaModulePreferences prefs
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

            @Override
            public AsaModulePreferences getPreferences() {
                return prefs;
            }

            @Override
            public String getRuntimeDiagnosticsJson() {
                return buildRuntimeDiagnosticsJson();
            }

            @Override
            public boolean isSafeModeActive() {
                return AsaRuntimeCoordinator.isSafeModeActive();
            }

            @Override
            public void dismissFloatingMenu() {
                AsaDeclarativeOverlayHost.dismissMenu();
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
                dispatchActivityResumed(activity);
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
