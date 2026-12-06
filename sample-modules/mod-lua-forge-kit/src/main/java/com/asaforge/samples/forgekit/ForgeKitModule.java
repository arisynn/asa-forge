/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.samples.forgekit;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaHostInfo;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import java.nio.charset.StandardCharsets;

/**
 * Independent API v2 .afmod Module #1:
 * Loads namespaced Lua script + Declarative Overlay schema from .afmod v2 payloads and communicates
 * with the Lua 5.4 host exclusively through AsaBridgeContext & FrameCommandQueue.
 */
public class ForgeKitModule implements AsaModuleEntry {
    private volatile boolean luaRegistered = false;
    private volatile boolean overlayRegistered = false;
    private volatile boolean hostReadySeen = false;
    private volatile int apiVer = 0;

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        apiVer = context.getAsaApiVersion();
        String luaSrc = context.readModuleLuaScript("forge_kit.lua");
        if (luaSrc != null) {
            luaRegistered = context.registerLuaModuleScript("forge_kit.lua", luaSrc);
        }
        byte[] schemaBytes = context.readModuleAsset("overlay_schema.json");
        if (schemaBytes != null) {
            overlayRegistered = context.registerDeclarativeOverlay(new String(schemaBytes, StandardCharsets.UTF_8));
        }
        context.logInfo("ForgeKit initialized: " + getDiagnosticSummary());
    }

    @Override
    public void onHostReady(AsaHostInfo hostInfo, AsaBridgeContext context) {
        hostReadySeen = true;
        context.logInfo("ForgeKit hostReady lua=" + hostInfo.luaVersionNum + " caps=0x" + Long.toHexString(hostInfo.capabilityFlags));
    }

    @Override
    public void onHostDetached() {
        hostReadySeen = false;
    }

    @Override
    public String getDiagnosticSummary() {
        return "api=v" + apiVer + " | lua=" + luaRegistered + " | overlay=" + overlayRegistered + " | hostReady=" + hostReadySeen;
    }
}
