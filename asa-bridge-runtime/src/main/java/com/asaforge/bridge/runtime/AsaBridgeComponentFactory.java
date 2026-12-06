/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.util.Log;

/**
 * Clean-room Android 16 (API 28-36) AppComponentFactory dispatcher for Asa Forge.
 * - Delegates Application/Activity/Provider/Service/Receiver creation to original host factory.
 * - Defers module initialization until Application.attachBaseContext() is complete
 *   (triggered cleanly right before first Activity/Provider/Service creation when baseContext != null).
 */
public class AsaBridgeComponentFactory extends AppComponentFactory {
    private static final String TAG = "AsaBridge_Factory";

    private static final String[] KNOWN_SANDBOX_DELEGATES = new String[] {
        "com.asaforge.sandbox.basic.SandboxBasicComponentFactory",
        "com.asaforge.sandbox.split.SandboxSplitComponentFactory",
        "com.wildre.patchtarget.DefaultTargetComponentFactory",
        "androidx.core.app.CoreComponentFactory"
    };

    private volatile AppComponentFactory delegate;
    private volatile Application capturedApp;
    private volatile ClassLoader capturedClassLoader;

    private synchronized AppComponentFactory resolveDelegate(ClassLoader cl) {
        if (delegate != null) return delegate;
        for (String candidate : KNOWN_SANDBOX_DELEGATES) {
            try {
                Class<?> cls = Class.forName(candidate, false, cl);
                Object inst = cls.getDeclaredConstructor().newInstance();
                if (inst instanceof AppComponentFactory) {
                    delegate = (AppComponentFactory) inst;
                    Log.i(TAG, "Delegated host AppComponentFactory -> " + candidate);
                    return delegate;
                }
            } catch (Throwable ignored) {
                // Try next known delegate
            }
        }
        return null;
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        capturedClassLoader = cl;
        AppComponentFactory d = resolveDelegate(cl);
        Application app = (d != null)
            ? d.instantiateApplication(cl, className)
            : super.instantiateApplication(cl, className);
        capturedApp = app;
        // Safe while baseContext is null: Application.mActivityLifecycleCallbacks is allocated at construction.
        app.registerActivityLifecycleCallbacks(AsaRuntimeCoordinator.createLifecycleForwarder(cl));
        return app;
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        // By the time instantiateActivity runs, Application.attachBaseContext() & Application.onCreate() have finished!
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        return (d != null)
            ? d.instantiateActivity(cl, className, intent)
            : super.instantiateActivity(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        return (d != null)
            ? d.instantiateProvider(cl, className)
            : super.instantiateProvider(cl, className);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        return (d != null)
            ? d.instantiateReceiver(cl, className, intent)
            : super.instantiateReceiver(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        return (d != null)
            ? d.instantiateService(cl, className, intent)
            : super.instantiateService(cl, className, intent);
    }
}
