/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Structured, thread-safe startup lifecycle diagnostic tracer for AsaBridge runtime.
 *
 * Tracks the deterministic startup pipeline stages:
 *   BOOTSTRAP_START -> CONFIG_VALIDATED -> FACTORY_RESOLVED -> APPLICATION_CREATED ->
 *   CONTEXT_READY -> NATIVE_BRIDGE_LOADED -> MODULE_INITIALIZED -> ACTIVITY_CREATED ->
 *   STARTUP_COMPLETE
 *
 * Records last completed stage, exact failure stage, exception type, message, and full stack trace
 * so startup crashes or misconfigurations are never silently hidden.
 */
public final class RuntimeStartupDiagnostics {
    private static final String TAG = "AsaBridge_Startup";

    public enum Stage {
        BOOTSTRAP_START,
        CONFIG_VALIDATED,
        FACTORY_RESOLVED,
        APPLICATION_CREATED,
        CONTEXT_READY,
        NATIVE_BRIDGE_LOADED,
        MODULE_INITIALIZED,
        ACTIVITY_CREATED,
        STARTUP_COMPLETE
    }

    public static final class StageEvent {
        public final Stage stage;
        public final long timestampMs;
        public final boolean ok;
        public final String detail;

        public StageEvent(Stage stage, long timestampMs, boolean ok, String detail) {
            this.stage = stage;
            this.timestampMs = timestampMs;
            this.ok = ok;
            this.detail = detail != null ? detail : "";
        }
    }

    public static final class Snapshot {
        public final String lastCompletedStage;
        public final String failedStage;
        public final String failureException;
        public final String failureMessage;
        public final String failureStackTrace;
        public final List<StageEvent> events;

        public Snapshot(
            String lastCompletedStage,
            String failedStage,
            String failureException,
            String failureMessage,
            String failureStackTrace,
            List<StageEvent> events
        ) {
            this.lastCompletedStage = lastCompletedStage != null ? lastCompletedStage : "";
            this.failedStage = failedStage != null ? failedStage : "";
            this.failureException = failureException != null ? failureException : "";
            this.failureMessage = failureMessage != null ? failureMessage : "";
            this.failureStackTrace = failureStackTrace != null ? failureStackTrace : "";
            this.events = Collections.unmodifiableList(new ArrayList<>(events));
        }

        public boolean hasFailure() {
            return !failedStage.isEmpty();
        }
    }

    private static final Object LOCK = new Object();
    private static final List<StageEvent> events = new ArrayList<>();
    private static volatile Stage lastCompletedStage = null;
    private static volatile Stage failedStage = null;
    private static volatile String failureException = "";
    private static volatile String failureMessage = "";
    private static volatile String failureStackTrace = "";

    private RuntimeStartupDiagnostics() {}

    public static void recordStage(Stage stage, String detail) {
        if (stage == null) return;
        String safeDetail = detail != null ? detail : "";
        synchronized (LOCK) {
            events.add(new StageEvent(stage, System.currentTimeMillis(), true, safeDetail));
            lastCompletedStage = stage;
        }
        safeLogInfo("[" + stage.name() + "] " + safeDetail);
    }

    public static void recordFailure(Stage stage, String reason, Throwable error) {
        String safeReason = reason != null ? reason : "";
        String exClass = error != null ? error.getClass().getName() : "";
        String exMsg = error != null && error.getMessage() != null ? error.getMessage() : safeReason;
        String stack = error != null ? formatStackTrace(error) : "";
        synchronized (LOCK) {
            events.add(new StageEvent(stage, System.currentTimeMillis(), false, safeReason));
            failedStage = stage;
            failureException = exClass;
            failureMessage = exMsg;
            failureStackTrace = stack;
        }
        safeLogError(
            "[FAILURE@" + (stage != null ? stage.name() : "UNKNOWN") + "] lastCompleted="
                + (lastCompletedStage != null ? lastCompletedStage.name() : "NONE")
                + " reason=" + safeReason
                + (exClass.isEmpty() ? "" : (" exception=" + exClass + ": " + exMsg)),
            error
        );
    }

    public static Snapshot snapshot() {
        synchronized (LOCK) {
            return new Snapshot(
                lastCompletedStage != null ? lastCompletedStage.name() : "",
                failedStage != null ? failedStage.name() : "",
                failureException,
                failureMessage,
                failureStackTrace,
                events
            );
        }
    }

    public static JSONObject toJsonObject() {
        Snapshot snap = snapshot();
        JSONObject obj = new JSONObject();
        try {
            obj.put("lastCompletedStage", snap.lastCompletedStage);
            obj.put("failedStage", snap.failedStage);
            obj.put("hasFailure", snap.hasFailure());
            if (!snap.failureException.isEmpty()) obj.put("failureException", snap.failureException);
            if (!snap.failureMessage.isEmpty()) obj.put("failureMessage", snap.failureMessage);
            if (!snap.failureStackTrace.isEmpty()) obj.put("failureStackTrace", snap.failureStackTrace);
            JSONArray arr = new JSONArray();
            for (StageEvent ev : snap.events) {
                JSONObject eo = new JSONObject();
                eo.put("stage", ev.stage.name());
                eo.put("ok", ev.ok);
                eo.put("timestampMs", ev.timestampMs);
                eo.put("detail", ev.detail);
                arr.put(eo);
            }
            obj.put("stages", arr);
        } catch (Throwable ignored) {}
        return obj;
    }

    public static void resetForTesting() {
        synchronized (LOCK) {
            events.clear();
            lastCompletedStage = null;
            failedStage = null;
            failureException = "";
            failureMessage = "";
            failureStackTrace = "";
        }
    }

    private static String formatStackTrace(Throwable t) {
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        t.printStackTrace(pw);
        pw.flush();
        String s = sw.toString();
        return s.length() > 4096 ? s.substring(0, 4096) + "\n...(truncated)" : s;
    }

    private static void safeLogInfo(String msg) {
        try {
            Log.i(TAG, msg);
        } catch (Throwable ignored) {
            // Pure JVM unit test environment where android.util.Log is unmocked
        }
    }

    private static void safeLogError(String msg, Throwable err) {
        try {
            if (err != null) Log.e(TAG, msg, err);
            else Log.e(TAG, msg);
        } catch (Throwable ignored) {
            // Pure JVM unit test environment where android.util.Log is unmocked
        }
    }
}
