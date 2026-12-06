/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.samples.vitality;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaHostInfo;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import java.nio.charset.StandardCharsets;

/**
 * Independent API v2 .afmod Module #2:
 * Combines Native C ABI module (libasa_vitality.so), Lua script, and Declarative Overlay
 * communicating with the Lua 5.4 host concurrently alongside ForgeKitModule.
 */
public class VitalityModule implements AsaModuleEntry {
    private volatile boolean nativeRegistered = false;
    private volatile boolean luaRegistered = false;
    private volatile boolean overlayRegistered = false;
    private volatile boolean hostReadySeen = false;
    private volatile int apiVer = 0;

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        apiVer = context.getAsaApiVersion();
        nativeRegistered = context.registerNativeModule("asa_vitality");
        String luaSrc = context.readModuleLuaScript("vitality_rules.lua");
        if (luaSrc != null) {
            luaRegistered = context.registerLuaModuleScript("vitality_rules.lua", luaSrc);
        }
        byte[] schemaBytes = context.readModuleAsset("overlay_schema.json");
        if (schemaBytes != null) {
            overlayRegistered = context.registerDeclarativeOverlay(new String(schemaBytes, StandardCharsets.UTF_8));
        }
        context.logInfo("Vitality initialized: " + getDiagnosticSummary());
    }

    @Override
    public void onHostReady(AsaHostInfo hostInfo, AsaBridgeContext context) {
        hostReadySeen = true;
    }

    @Override
    public void onHostDetached() {
        hostReadySeen = false;
    }

    @Override
    public String getDiagnosticSummary() {
        return "api=v" + apiVer + " | nativeCABI=" + nativeRegistered + " | lua=" + luaRegistered
            + " | overlay=" + overlayRegistered + " | hostReady=" + hostReadySeen;
    }
}
