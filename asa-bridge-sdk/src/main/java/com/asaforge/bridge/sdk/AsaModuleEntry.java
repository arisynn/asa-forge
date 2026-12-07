/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

import android.app.Activity;

/**
 * Contract implemented by external .afmod modules.
 * - Runtime initialization (onModuleInit) is strictly separated from host-ready lifecycle (onHostReady / onHostDetached).
 * - Managed JVM exceptions are isolated per module (FAILED); native POSIX signals (SIGSEGV/SIGABRT)
 *   cannot be caught by Java try/catch and will terminate the target process.
 */
public interface AsaModuleEntry {
    void onModuleInit(AsaBridgeContext context);

    default void onActivityCreated(Activity activity, AsaBridgeContext context) {}

    default void onActivityResumed(Activity activity, AsaBridgeContext context) {}

    default void onActivityDestroyed(Activity activity) {}

    /** Invoked strictly after the authorized native/Lua host attaches and advertises capabilities. */
    default void onHostReady(AsaHostInfo hostInfo, AsaBridgeContext context) {}

    /** Invoked when the authorized native/Lua host detaches or resets its simulation session. */
    default void onHostDetached() {}

    default void onModuleShutdown() {}

    default String getDiagnosticSummary() {
        return "active";
    }
}
