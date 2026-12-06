/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

import android.app.Activity;

/**
 * Contract implemented by external .afmod modules.
 * New methods in future API versions MUST be Java default methods for binary backward compatibility.
 */
public interface AsaModuleEntry {
    /**
     * Called once after Application.attachBaseContext() has completed (Application Context is ready)
     * and before the first Activity.onCreate().
     * Managed JVM exceptions are caught and recorded as FAILED; native POSIX signals (SIGSEGV/SIGABRT)
     * cannot be isolated by Java try/catch and will terminate the target process.
     */
    void onModuleInit(AsaBridgeContext context);

    default void onActivityCreated(Activity activity, AsaBridgeContext context) {}

    default void onActivityDestroyed(Activity activity) {}

    default String getDiagnosticSummary() {
        return "active";
    }
}
