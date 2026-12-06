/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

import android.app.Application;

/**
 * Stable API v1 runtime context supplied to external Asa Forge modules inside authorized sandbox hosts.
 * All methods on Application (getAssets(), getFilesDir(), getPackageManager()) are guaranteed attached
 * and non-null when AsaModuleEntry.onModuleInit(context) is invoked.
 */
public interface AsaBridgeContext {
    int getAsaApiVersion();
    String getModuleId();
    String getModuleVersion();
    String getTargetPackageName();
    Application getApplication();
    String readDefaultConfigJson();
    boolean loadNativeLibrary(String libBaseName);
    void logInfo(String message);
    void logError(String message, Throwable error);
}
