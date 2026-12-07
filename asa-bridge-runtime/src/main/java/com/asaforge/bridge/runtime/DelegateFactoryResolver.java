/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Deterministic, fail-closed delegate factory resolution helper.
 *
 * Reads assets/asaforge/runtime-config.json from:
 * 1. ClassLoader.getResourceAsStream("assets/asaforge/runtime-config.json")
 * 2. Fallback deterministic APK ZIP lookup via ApplicationInfo.sourceDir (API 29+ instantiateClassLoader)
 *
 * Validates JSON syntax using JSONObject (never fragile regex), checks class identifier syntax,
 * rejects self-recursion into AsaBridgeComponentFactory, and fails closed on malformed config
 * or invalid declared delegates without silent fallback guessing.
 */
public final class DelegateFactoryResolver {
    public static final String SELF_FACTORY_CLASS = "com.asaforge.bridge.runtime.AsaBridgeComponentFactory";
    public static final String RUNTIME_CONFIG_RESOURCE = "assets/asaforge/runtime-config.json";
    private static final int MAX_CONFIG_BYTES = 256 * 1024;

    private static final Pattern VALID_CLASS_NAME =
        Pattern.compile("^[a-zA-Z_$][a-zA-Z0-9_$]*(\\.[a-zA-Z_$][a-zA-Z0-9_$]*)+$");

    public enum ResolutionSource {
        CONFIG_CLASSPATH_RESOURCE,
        CONFIG_APK_ZIP,
        DEFAULT_SUPER,
        INVALID_REJECTED,
        CONFIG_MALFORMED
    }

    public static final class ResolutionResult {
        public final String className;
        public final ResolutionSource source;
        public final String reason;
        public final boolean configPresent;
        public final Throwable cause;

        public ResolutionResult(String className, ResolutionSource source, String reason) {
            this(className, source, reason, source != ResolutionSource.DEFAULT_SUPER, null);
        }

        public ResolutionResult(
            String className,
            ResolutionSource source,
            String reason,
            boolean configPresent,
            Throwable cause
        ) {
            this.className = className;
            this.source = source;
            this.reason = reason != null ? reason : "";
            this.configPresent = configPresent;
            this.cause = cause;
        }

        public boolean isFailure() {
            return source == ResolutionSource.INVALID_REJECTED || source == ResolutionSource.CONFIG_MALFORMED;
        }
    }

    private DelegateFactoryResolver() {}

    public static boolean isValidDelegateClassName(String candidate) {
        if (candidate == null) return false;
        String trimmed = candidate.trim();
        if (trimmed.isEmpty()) return false;
        if (SELF_FACTORY_CLASS.equals(trimmed)) return false;
        return VALID_CLASS_NAME.matcher(trimmed).matches();
    }

    public static ResolutionResult resolveFromJsonText(String jsonText) {
        return resolveFromJsonText(jsonText, ResolutionSource.CONFIG_CLASSPATH_RESOURCE);
    }

    public static ResolutionResult resolveFromJsonText(String jsonText, ResolutionSource successSource) {
        if (jsonText == null || jsonText.trim().isEmpty()) {
            return new ResolutionResult(
                null,
                ResolutionSource.CONFIG_MALFORMED,
                "runtime-config.json is present but empty",
                true,
                null
            );
        }
        try {
            JSONObject root = new JSONObject(jsonText);
            if (!root.has("delegateFactory") || root.isNull("delegateFactory")) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.DEFAULT_SUPER,
                    "delegateFactory absent in validated runtime-config.json",
                    true,
                    null
                );
            }
            Object rawVal = root.get("delegateFactory");
            if (!(rawVal instanceof String)) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.CONFIG_MALFORMED,
                    "delegateFactory field must be a string in runtime-config.json",
                    true,
                    null
                );
            }
            String declared = ((String) rawVal).trim();
            if (declared.isEmpty()) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.DEFAULT_SUPER,
                    "Host declares no custom AppComponentFactory",
                    true,
                    null
                );
            }
            if (!isValidDelegateClassName(declared)) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.INVALID_REJECTED,
                    "Rejected invalid or self-recursive delegateFactory: '" + declared + "'",
                    true,
                    null
                );
            }
            return new ResolutionResult(
                declared,
                successSource,
                "Declared explicitly in runtime-config.json (" + successSource.name() + ")",
                true,
                null
            );
        } catch (Throwable t) {
            return new ResolutionResult(
                null,
                ResolutionSource.CONFIG_MALFORMED,
                "Malformed runtime-config.json: " + t.getMessage(),
                true,
                t
            );
        }
    }

    public static ResolutionResult resolveFromClassLoader(ClassLoader cl) {
        return resolveDeterministic(cl, null);
    }

    public static ResolutionResult resolveFromApkPath(String apkSourcePath) {
        if (apkSourcePath == null || apkSourcePath.trim().isEmpty()) {
            return new ResolutionResult(
                null,
                ResolutionSource.DEFAULT_SUPER,
                "No APK sourceDir available",
                false,
                null
            );
        }
        File apkFile = new File(apkSourcePath);
        if (!apkFile.isFile() || !apkFile.canRead()) {
            return new ResolutionResult(
                null,
                ResolutionSource.DEFAULT_SUPER,
                "APK sourceDir unreadable: " + apkSourcePath,
                false,
                null
            );
        }
        try (ZipFile zip = new ZipFile(apkFile)) {
            ZipEntry entry = zip.getEntry(RUNTIME_CONFIG_RESOURCE);
            if (entry == null) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.DEFAULT_SUPER,
                    "No runtime-config.json in APK (" + apkFile.getName() + ")",
                    false,
                    null
                );
            }
            try (InputStream is = zip.getInputStream(entry)) {
                String text = readBoundedUtf8(is);
                return resolveFromJsonText(text, ResolutionSource.CONFIG_APK_ZIP);
            }
        } catch (Throwable t) {
            return new ResolutionResult(
                null,
                ResolutionSource.CONFIG_MALFORMED,
                "Failed reading runtime-config.json from APK ZIP: " + t.getMessage(),
                true,
                t
            );
        }
    }

    /**
     * Deterministic two-step lookup:
     * 1) ClassLoader.getResourceAsStream("assets/asaforge/runtime-config.json")
     * 2) Direct APK ZIP read from ApplicationInfo.sourceDir if ClassLoader resource is unavailable.
     * Never falls back to hardcoded class guessing.
     */
    public static ResolutionResult resolveDeterministic(ClassLoader cl, String apkSourcePath) {
        if (cl != null) {
            try (InputStream is = cl.getResourceAsStream(RUNTIME_CONFIG_RESOURCE)) {
                if (is != null) {
                    String text = readBoundedUtf8(is);
                    return resolveFromJsonText(text, ResolutionSource.CONFIG_CLASSPATH_RESOURCE);
                }
            } catch (Throwable t) {
                return new ResolutionResult(
                    null,
                    ResolutionSource.CONFIG_MALFORMED,
                    "Error reading runtime-config.json from ClassLoader: " + t.getMessage(),
                    true,
                    t
                );
            }
        }
        if (apkSourcePath != null && !apkSourcePath.trim().isEmpty()) {
            return resolveFromApkPath(apkSourcePath);
        }
        return new ResolutionResult(
            null,
            ResolutionSource.DEFAULT_SUPER,
            "runtime-config.json not present on ClassLoader or sourceDir; using Android default AppComponentFactory",
            false,
            null
        );
    }

    private static String readBoundedUtf8(InputStream is) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[2048];
        int n;
        while ((n = is.read(buf)) > 0) {
            if (out.size() + n > MAX_CONFIG_BYTES) {
                throw new IllegalStateException("runtime-config.json exceeds " + MAX_CONFIG_BYTES + " byte limit");
            }
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }
}
