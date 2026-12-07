/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package org.karisyono.mod.spd;

/**
 * JNI bridge for libasa_spd_native.so (ARM64 C++17, 16 KB ELF aligned).
 * Falls back cleanly to JVM equivalents when running on non-ARM64 hosts.
 */
public final class SpdNativeCore {
    private static volatile boolean loaded = false;

    private SpdNativeCore() {}

    public static void markLoaded(boolean isLoaded) {
        loaded = isLoaded;
    }

    public static boolean isLoaded() {
        return loaded;
    }

    public static String getBanner() {
        if (!loaded) return "JVM Fallback (libasa_spd_native.so unavailable)";
        try {
            return nativeGetEngineBanner();
        } catch (Throwable t) {
            return "Native Error: " + t.getClass().getSimpleName();
        }
    }

    public static int computeCombatIndex(int hp, int ht, int str, int depth, int gold) {
        if (loaded) {
            try {
                return nativeComputeCombatIndex(hp, ht, str, depth, gold);
            } catch (Throwable ignored) {}
        }
        double hpRatio = Math.max(0.0, Math.min(1.0, hp / (double) Math.max(1, ht)));
        return (int) Math.round(hpRatio * 100.0);
    }

    public static float clampTimeScale(float requested) {
        if (loaded) {
            try {
                return nativeClampTimeScale(requested);
            } catch (Throwable ignored) {}
        }
        return Math.max(0.5f, Math.min(3.0f, requested));
    }

    public static long recordAction(int actionCode) {
        if (loaded) {
            try {
                return nativeRecordAction(actionCode);
            } catch (Throwable ignored) {}
        }
        return 0L;
    }

    public static long getOpCount() {
        if (loaded) {
            try {
                return nativeGetOpCount();
            } catch (Throwable ignored) {}
        }
        return 0L;
    }

    private static native String nativeGetEngineBanner();
    private static native int nativeComputeCombatIndex(int hp, int ht, int strength, int depth, int gold);
    private static native float nativeClampTimeScale(float requested);
    private static native long nativeRecordAction(int actionCode);
    private static native long nativeGetOpCount();
}
