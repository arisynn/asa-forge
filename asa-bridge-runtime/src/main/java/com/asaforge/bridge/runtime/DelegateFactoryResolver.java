/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Explicit, validated delegate factory resolution helper.
 * Reads delegateFactory from assets/asaforge/runtime-config.json via ClassLoader.getResourceAsStream
 * (usable prior to Application.attachBaseContext()), validates class identifier syntax, and rejects
 * self-recursion into AsaBridgeComponentFactory.
 */
public final class DelegateFactoryResolver {
    public static final String SELF_FACTORY_CLASS = "com.asaforge.bridge.runtime.AsaBridgeComponentFactory";
    public static final String RUNTIME_CONFIG_RESOURCE = "assets/asaforge/runtime-config.json";

    private static final Pattern VALID_CLASS_NAME =
        Pattern.compile("^[a-zA-Z_$][a-zA-Z0-9_$]*(\\.[a-zA-Z_$][a-zA-Z0-9_$]*)+$");
    private static final Pattern DELEGATE_FIELD =
        Pattern.compile("\"delegateFactory\"\\s*:\\s*\"([^\"]*)\"");

    public enum ResolutionSource {
        CONFIG_CLASSPATH_RESOURCE,
        FALLBACK_LEGACY,
        DEFAULT_SUPER,
        INVALID_REJECTED
    }

    public static final class ResolutionResult {
        public final String className;
        public final ResolutionSource source;
        public final String reason;

        public ResolutionResult(String className, ResolutionSource source, String reason) {
            this.className = className;
            this.source = source;
            this.reason = reason;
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
        if (jsonText == null || jsonText.trim().isEmpty()) {
            return new ResolutionResult(null, ResolutionSource.DEFAULT_SUPER, "Empty runtime-config.json");
        }
        Matcher m = DELEGATE_FIELD.matcher(jsonText);
        if (!m.find()) {
            return new ResolutionResult(null, ResolutionSource.DEFAULT_SUPER, "delegateFactory field absent");
        }
        String declared = m.group(1).trim();
        if (declared.isEmpty()) {
            return new ResolutionResult(null, ResolutionSource.DEFAULT_SUPER, "Host declares no custom AppComponentFactory");
        }
        if (!isValidDelegateClassName(declared)) {
            return new ResolutionResult(
                null,
                ResolutionSource.INVALID_REJECTED,
                "Rejected invalid or recursive delegateFactory: '" + declared + "'"
            );
        }
        return new ResolutionResult(declared, ResolutionSource.CONFIG_CLASSPATH_RESOURCE, "Declared explicitly in runtime-config.json");
    }

    public static ResolutionResult resolveFromClassLoader(ClassLoader cl) {
        if (cl == null) {
            return new ResolutionResult(null, ResolutionSource.DEFAULT_SUPER, "Null ClassLoader");
        }
        try (InputStream is = cl.getResourceAsStream(RUNTIME_CONFIG_RESOURCE)) {
            if (is == null) {
                return new ResolutionResult(null, ResolutionSource.FALLBACK_LEGACY, "Classpath resource unavailable before attachBaseContext");
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[2048];
            int n;
            while ((n = is.read(buf)) > 0) {
                out.write(buf, 0, n);
                if (out.size() > 256 * 1024) break;
            }
            return resolveFromJsonText(new String(out.toByteArray(), StandardCharsets.UTF_8));
        } catch (Throwable t) {
            return new ResolutionResult(null, ResolutionSource.FALLBACK_LEGACY, "Resource stream error: " + t.getMessage());
        }
    }
}
