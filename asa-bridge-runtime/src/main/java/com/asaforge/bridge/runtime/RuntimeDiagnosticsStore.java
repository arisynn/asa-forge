/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Emits structured on-device runtime diagnostics JSON into target filesDir/asaforge/runtime-diagnostics.json.
 */
public final class RuntimeDiagnosticsStore {
    private RuntimeDiagnosticsStore() {}

    public static String buildJson(
        String packageName,
        String delegateSource,
        String delegateFactory,
        boolean nativeBridgeAvailable,
        String nativeStatsJson,
        List<String> quarantinedModules,
        List<AsaRuntimeCoordinator.ModuleTelemetry> telemetry
    ) {
        try {
            JSONObject root = new JSONObject();
            root.put("packageName", packageName != null ? packageName : "");
            root.put("delegateSource", delegateSource != null ? delegateSource : "");
            root.put("delegateFactory", delegateFactory != null ? delegateFactory : "");
            root.put("nativeBridgeAvailable", nativeBridgeAvailable);
            root.put("safeModeActive", quarantinedModules != null && !quarantinedModules.isEmpty());
            JSONArray qArr = new JSONArray();
            if (quarantinedModules != null) {
                for (String q : quarantinedModules) qArr.put(q);
            }
            root.put("quarantinedModules", qArr);
            JSONArray mods = new JSONArray();
            if (telemetry != null) {
                for (AsaRuntimeCoordinator.ModuleTelemetry t : telemetry) {
                    JSONObject mo = new JSONObject();
                    mo.put("moduleId", t.moduleId);
                    mo.put("version", t.version);
                    mo.put("negotiatedApiVersion", t.negotiatedApiVersion);
                    mo.put("state", t.state);
                    mo.put("summary", t.summary);
                    if (t.error != null && !t.error.isEmpty()) mo.put("error", t.error);
                    mods.put(mo);
                }
            }
            root.put("modules", mods);
            if (nativeStatsJson != null && nativeStatsJson.startsWith("{")) {
                try {
                    root.put("nativeQueueStats", new JSONObject(nativeStatsJson));
                } catch (Throwable ignored) {}
            }
            return root.toString(2);
        } catch (Throwable ignored) {
            return "{}";
        }
    }

    public static void writeSnapshot(File outFile, String json) {
        if (outFile == null || json == null) return;
        try {
            File p = outFile.getParentFile();
            if (p != null && !p.exists()) p.mkdirs();
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(json.getBytes(StandardCharsets.UTF_8));
            }
        } catch (Throwable ignored) {}
    }
}
