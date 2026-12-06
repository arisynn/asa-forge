/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

/**
 * Capability flags advertised by an authorized host and scoped per module.
 */
public final class AsaHostCapability {
    public static final long LOGGING       = 1L << 0;
    public static final long CONFIG        = 1L << 1;
    public static final long TICK          = 1L << 2;
    public static final long LUA_54        = 1L << 3;
    public static final long FRAME_QUEUE   = 1L << 4;
    public static final long OVERLAY_UI    = 1L << 5;
    public static final long ASSETS        = 1L << 6;
    public static final long ITEM_SPAWN    = 1L << 8;
    public static final long INVENTORY_TX  = 1L << 9;
    public static final long PLAYER_STATS  = 1L << 10;
    public static final long CRAFTING      = 1L << 11;
    public static final long SIM_SPEED     = 1L << 12;

    public static long fromName(String name) {
        if (name == null) return 0L;
        switch (name.trim().toUpperCase()) {
            case "LOGGING": return LOGGING;
            case "CONFIG": return CONFIG;
            case "TICK": return TICK;
            case "LUA_54": return LUA_54;
            case "FRAME_QUEUE": return FRAME_QUEUE;
            case "OVERLAY_UI": return OVERLAY_UI;
            case "ASSETS": return ASSETS;
            case "ITEM_SPAWN": return ITEM_SPAWN;
            case "INVENTORY_TX": return INVENTORY_TX;
            case "PLAYER_STATS": return PLAYER_STATS;
            case "CRAFTING": return CRAFTING;
            case "SIM_SPEED": return SIM_SPEED;
            default: return 0L;
        }
    }

    private AsaHostCapability() {}
}
