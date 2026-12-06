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
 * - Resolves host delegate explicitly from assets/asaforge/runtime-config.json via ClassLoader
 *   resource stream (validated against self-recursion and AppComponentFactory assignability).
 * - Retains temporary legacy fallback ONLY if classpath resource is unavailable prior to
 *   attachBaseContext(), recording exact delegateResolutionSource for real Android 16 verification.
 * - Defers module initialization until Application.attachBaseContext() completes.
 */
public class AsaBridgeComponentFactory extends AppComponentFactory {
    private static final String TAG = "AsaBridge_Factory";

    // Temporary fallback retained strictly until CONFIG_CLASSPATH_RESOURCE is verified on real Android 16 hardware (Revision #1)
    private static final String[] LEGACY_FALLBACK_DELEGATES = new String[] {
        "com.asaforge.sandbox.basic.SandboxBasicComponentFactory",
        "com.asaforge.sandbox.split.SandboxSplitComponentFactory",
        "com.asaforge.sandbox.lua.SandboxLuaComponentFactory",
        "com.wildre.patchtarget.DefaultTargetComponentFactory",
        "androidx.core.app.CoreComponentFactory"
    };

    private static volatile String lastResolutionSource = "UNRESOLVED";
    private static volatile String lastResolvedDelegate = "";

    private volatile AppComponentFactory delegate;
    private volatile boolean resolutionAttempted = false;
    private volatile Application capturedApp;
    private volatile ClassLoader capturedClassLoader;

    public static String getLastResolutionSource() {
        return lastResolutionSource;
    }

    public static String getLastResolvedDelegate() {
        return lastResolvedDelegate;
    }

    private synchronized AppComponentFactory resolveDelegate(ClassLoader cl) {
        if (resolutionAttempted) return delegate;
        resolutionAttempted = true;

        DelegateFactoryResolver.ResolutionResult res = DelegateFactoryResolver.resolveFromClassLoader(cl);
        if (res.source == DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE && res.className != null) {
            AppComponentFactory loaded = instantiateValidatedFactory(cl, res.className);
            if (loaded != null) {
                delegate = loaded;
                lastResolutionSource = DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE.name();
                lastResolvedDelegate = res.className;
                Log.i(TAG, "Explicit host delegate resolved via CONFIG_CLASSPATH_RESOURCE -> " + res.className);
                return delegate;
            }
            lastResolutionSource = DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED.name();
            Log.w(TAG, "Declared delegateFactory could not be loaded as AppComponentFactory: " + res.className);
            return null;
        }

        if (res.source == DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED) {
            lastResolutionSource = res.source.name();
            Log.w(TAG, res.reason);
            return null;
        }

        if (res.source == DelegateFactoryResolver.ResolutionSource.DEFAULT_SUPER) {
            lastResolutionSource = res.source.name();
            Log.i(TAG, "Host declares no custom AppComponentFactory; using Android default super.");
            return null;
        }

        // FALLBACK_LEGACY only when ClassLoader.getResourceAsStream returned null prior to attachBaseContext
        for (String candidate : LEGACY_FALLBACK_DELEGATES) {
            AppComponentFactory loaded = instantiateValidatedFactory(cl, candidate);
            if (loaded != null) {
                delegate = loaded;
                lastResolutionSource = DelegateFactoryResolver.ResolutionSource.FALLBACK_LEGACY.name();
                lastResolvedDelegate = candidate;
                Log.i(TAG, "Host delegate resolved via FALLBACK_LEGACY -> " + candidate + " (" + res.reason + ")");
                return delegate;
            }
        }
        lastResolutionSource = DelegateFactoryResolver.ResolutionSource.DEFAULT_SUPER.name();
        return null;
    }

    private AppComponentFactory instantiateValidatedFactory(ClassLoader cl, String className) {
        if (!DelegateFactoryResolver.isValidDelegateClassName(className)) return null;
        try {
            Class<?> cls = Class.forName(className, false, cl);
            if (!AppComponentFactory.class.isAssignableFrom(cls)) {
                Log.w(TAG, "Class is not an AppComponentFactory: " + className);
                return null;
            }
            return (AppComponentFactory) cls.getDeclaredConstructor().newInstance();
        } catch (Throwable ignored) {
            return null;
        }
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
        app.registerActivityLifecycleCallbacks(AsaRuntimeCoordinator.createLifecycleForwarder(cl));
        return app;
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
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
