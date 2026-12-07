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
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.util.Log;

/**
 * Deterministic, fail-closed Android 9–16 (API 28–36) AppComponentFactory dispatcher for Asa Forge.
 *
 * Guarantees:
 * - Overrides instantiateClassLoader (API 29+) to capture ApplicationInfo.sourceDir early and forward
 *   custom classloader creation to the host delegate factory.
 * - Resolves host delegate deterministically from assets/asaforge/runtime-config.json via ClassLoader
 *   resource stream or direct APK ZIP lookup (ZERO hardcoded fallback guessing).
 * - Fail-closed: malformed runtime-config.json, self-recursive delegates, or declared delegates that
 *   fail to load/instantiate are NEVER silently swallowed; full diagnostics are logged and thrown.
 * - Guards against indirect factory recursion via thread-local re-entrancy depth check.
 * - Defers module initialization strictly until Application.attachBaseContext() completes.
 */
public class AsaBridgeComponentFactory extends AppComponentFactory {
    private static final String TAG = "AsaBridge_Factory";

    private static volatile String lastResolutionSource = "UNRESOLVED";
    private static volatile String lastResolvedDelegate = "";
    private static volatile String lastFailureReason = "";

    private static final ThreadLocal<Integer> REENTRANCY_DEPTH = new ThreadLocal<Integer>() {
        @Override
        protected Integer initialValue() {
            return 0;
        }
    };

    private volatile AppComponentFactory delegate;
    private volatile boolean resolutionAttempted = false;
    private volatile boolean bootstrapLogged = false;
    private volatile Application capturedApp;
    private volatile ClassLoader capturedClassLoader;
    private volatile String capturedSourceDir;

    public static String getLastResolutionSource() {
        return lastResolutionSource;
    }

    public static String getLastResolvedDelegate() {
        return lastResolvedDelegate;
    }

    public static String getLastFailureReason() {
        return lastFailureReason;
    }

    public static void resetForTesting() {
        lastResolutionSource = "UNRESOLVED";
        lastResolvedDelegate = "";
        lastFailureReason = "";
        REENTRANCY_DEPTH.set(0);
    }

    private void ensureBootstrapMarked(String entryPoint) {
        if (!bootstrapLogged) {
            bootstrapLogged = true;
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.BOOTSTRAP_START,
                "AsaBridgeComponentFactory entered via " + entryPoint + " (API " + Build.VERSION.SDK_INT + ")"
            );
        }
    }

    private synchronized AppComponentFactory resolveDelegate(ClassLoader cl) {
        if (resolutionAttempted) return delegate;
        resolutionAttempted = true;

        DelegateFactoryResolver.ResolutionResult res =
            DelegateFactoryResolver.resolveDeterministic(cl, capturedSourceDir);

        if (res.source == DelegateFactoryResolver.ResolutionSource.CONFIG_MALFORMED) {
            lastResolutionSource = res.source.name();
            lastResolvedDelegate = "";
            lastFailureReason = res.reason;
            IllegalStateException ex = new IllegalStateException(
                "AsaBridge fail-closed: malformed runtime-config.json (" + res.reason + ")",
                res.cause
            );
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.CONFIG_VALIDATED,
                res.reason,
                ex
            );
            throw ex;
        }

        if (res.source == DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED) {
            lastResolutionSource = res.source.name();
            lastResolvedDelegate = "";
            lastFailureReason = res.reason;
            IllegalStateException ex = new IllegalStateException(
                "AsaBridge fail-closed: " + res.reason
            );
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
                res.reason,
                ex
            );
            throw ex;
        }

        if (res.configPresent) {
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.CONFIG_VALIDATED,
                "runtime-config.json parsed via " + res.source.name()
            );
        }

        if ((res.source == DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE
                || res.source == DelegateFactoryResolver.ResolutionSource.CONFIG_APK_ZIP)
            && res.className != null) {
            AppComponentFactory loaded = instantiateValidatedFactoryOrThrow(cl, res.className);
            delegate = loaded;
            lastResolutionSource = res.source.name();
            lastResolvedDelegate = res.className;
            lastFailureReason = "";
            RuntimeStartupDiagnostics.recordStage(
                RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
                res.source.name() + " -> " + res.className
            );
            safeLogInfo("Explicit host delegate resolved via " + res.source.name() + " -> " + res.className);
            return delegate;
        }

        lastResolutionSource = DelegateFactoryResolver.ResolutionSource.DEFAULT_SUPER.name();
        lastResolvedDelegate = "";
        lastFailureReason = "";
        RuntimeStartupDiagnostics.recordStage(
            RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
            "DEFAULT_SUPER (" + res.reason + ")"
        );
        safeLogInfo("Host declares no custom AppComponentFactory; using Android default super.");
        return null;
    }

    private AppComponentFactory instantiateValidatedFactoryOrThrow(ClassLoader cl, String className) {
        if (!DelegateFactoryResolver.isValidDelegateClassName(className)) {
            IllegalStateException ex = new IllegalStateException(
                "AsaBridge fail-closed: invalid or recursive delegateFactory class name '" + className + "'"
            );
            lastResolutionSource = DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED.name();
            lastFailureReason = ex.getMessage();
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
                ex.getMessage(),
                ex
            );
            throw ex;
        }
        try {
            Class<?> cls = Class.forName(className, false, cl);
            if (AsaBridgeComponentFactory.class.isAssignableFrom(cls)) {
                throw new IllegalStateException("Recursive delegateFactory subtype of AsaBridgeComponentFactory: " + className);
            }
            if (!AppComponentFactory.class.isAssignableFrom(cls)) {
                throw new IllegalStateException("Declared delegateFactory does not extend AppComponentFactory: " + className);
            }
            return (AppComponentFactory) cls.getDeclaredConstructor().newInstance();
        } catch (Throwable t) {
            lastResolutionSource = DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED.name();
            lastResolvedDelegate = "";
            String reason = "Declared delegateFactory '" + className + "' failed to load/instantiate: "
                + t.getClass().getSimpleName() + ": " + t.getMessage();
            lastFailureReason = reason;
            IllegalStateException ex = (t instanceof IllegalStateException && t.getMessage() != null
                && t.getMessage().startsWith("AsaBridge fail-closed:"))
                ? (IllegalStateException) t
                : new IllegalStateException("AsaBridge fail-closed: " + reason, t);
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
                reason,
                ex
            );
            throw ex;
        }
    }

    private void enterDelegateGuard(String method) {
        Integer cur = REENTRANCY_DEPTH.get();
        int depth = cur != null ? cur : 0;
        if (depth > 0) {
            IllegalStateException ex = new IllegalStateException(
                "AsaBridge fail-closed: recursive AppComponentFactory delegation detected in " + method
            );
            RuntimeStartupDiagnostics.recordFailure(
                RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED,
                ex.getMessage(),
                ex
            );
            throw ex;
        }
        REENTRANCY_DEPTH.set(depth + 1);
    }

    private void exitDelegateGuard() {
        Integer cur = REENTRANCY_DEPTH.get();
        int depth = cur != null ? cur : 0;
        REENTRANCY_DEPTH.set(Math.max(0, depth - 1));
    }

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        ensureBootstrapMarked("instantiateClassLoader");
        capturedClassLoader = cl;
        if (aInfo != null && aInfo.sourceDir != null && !aInfo.sourceDir.isEmpty()) {
            capturedSourceDir = aInfo.sourceDir;
        }
        AppComponentFactory d = resolveDelegate(cl);
        if (d != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            enterDelegateGuard("instantiateClassLoader");
            try {
                ClassLoader delegated = d.instantiateClassLoader(cl, aInfo);
                if (delegated != null) {
                    capturedClassLoader = delegated;
                }
                return delegated;
            } finally {
                exitDelegateGuard();
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return super.instantiateClassLoader(cl, aInfo);
        }
        return cl;
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ensureBootstrapMarked("instantiateApplication");
        capturedClassLoader = cl;
        AppComponentFactory d = resolveDelegate(cl);
        Application app;
        if (d != null) {
            enterDelegateGuard("instantiateApplication");
            try {
                app = d.instantiateApplication(cl, className);
            } finally {
                exitDelegateGuard();
            }
        } else {
            app = super.instantiateApplication(cl, className);
        }
        capturedApp = app;
        app.registerActivityLifecycleCallbacks(AsaRuntimeCoordinator.createLifecycleForwarder(cl));
        RuntimeStartupDiagnostics.recordStage(
            RuntimeStartupDiagnostics.Stage.APPLICATION_CREATED,
            "Application=" + (app != null ? app.getClass().getName() : "null")
        );
        return app;
    }

    @Override
    public Activity instantiateActivity(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ensureBootstrapMarked("instantiateActivity");
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        if (d != null) {
            enterDelegateGuard("instantiateActivity");
            try {
                return d.instantiateActivity(cl, className, intent);
            } finally {
                exitDelegateGuard();
            }
        }
        return super.instantiateActivity(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ensureBootstrapMarked("instantiateProvider");
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        if (d != null) {
            enterDelegateGuard("instantiateProvider");
            try {
                return d.instantiateProvider(cl, className);
            } finally {
                exitDelegateGuard();
            }
        }
        return super.instantiateProvider(cl, className);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ensureBootstrapMarked("instantiateReceiver");
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        if (d != null) {
            enterDelegateGuard("instantiateReceiver");
            try {
                return d.instantiateReceiver(cl, className, intent);
            } finally {
                exitDelegateGuard();
            }
        }
        return super.instantiateReceiver(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent)
        throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        ensureBootstrapMarked("instantiateService");
        AsaRuntimeCoordinator.ensureInitialized(capturedApp, cl != null ? cl : capturedClassLoader);
        AppComponentFactory d = resolveDelegate(cl);
        if (d != null) {
            enterDelegateGuard("instantiateService");
            try {
                return d.instantiateService(cl, className, intent);
            } finally {
                exitDelegateGuard();
            }
        }
        return super.instantiateService(cl, className, intent);
    }

    private static void safeLogInfo(String msg) {
        try {
            Log.i(TAG, msg);
        } catch (Throwable ignored) {}
    }
}
