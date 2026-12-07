/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class DelegateFactoryResolverTest {

    @Test
    public void resolvesValidExplicitDelegateFromRuntimeConfig() {
        String cfg = "{\"schemaVersion\":2,\"delegateFactory\":\"com.asaforge.sandbox.lua.SandboxLuaComponentFactory\"}";
        DelegateFactoryResolver.ResolutionResult res = DelegateFactoryResolver.resolveFromJsonText(cfg);
        assertEquals(DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE, res.source);
        assertEquals("com.asaforge.sandbox.lua.SandboxLuaComponentFactory", res.className);
    }

    @Test
    public void rejectsSelfRecursionAndMalformedClassNames() {
        String selfLoop = "{\"delegateFactory\":\"com.asaforge.bridge.runtime.AsaBridgeComponentFactory\"}";
        DelegateFactoryResolver.ResolutionResult r1 = DelegateFactoryResolver.resolveFromJsonText(selfLoop);
        assertEquals(DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED, r1.source);
        assertNull(r1.className);

        String malformed = "{\"delegateFactory\":\"not a valid class!!\"}";
        DelegateFactoryResolver.ResolutionResult r2 = DelegateFactoryResolver.resolveFromJsonText(malformed);
        assertEquals(DelegateFactoryResolver.ResolutionSource.INVALID_REJECTED, r2.source);
        assertNull(r2.className);

        assertFalse(DelegateFactoryResolver.isValidDelegateClassName("SimpleClassWithoutPackage"));
        assertTrue(DelegateFactoryResolver.isValidDelegateClassName("androidx.core.app.CoreComponentFactory"));
    }

    @Test
    public void handlesBlankDelegateAndClassLoaderResourceStream() {
        String emptyDel = "{\"delegateFactory\":\"\"}";
        DelegateFactoryResolver.ResolutionResult rEmpty = DelegateFactoryResolver.resolveFromJsonText(emptyDel);
        assertEquals(DelegateFactoryResolver.ResolutionSource.DEFAULT_SUPER, rEmpty.source);

        final byte[] cfgBytes = "{\"delegateFactory\":\"com.asaforge.sandbox.basic.SandboxBasicComponentFactory\"}"
            .getBytes(StandardCharsets.UTF_8);
        ClassLoader mockCl = new ClassLoader() {
            @Override
            public InputStream getResourceAsStream(String name) {
                if (DelegateFactoryResolver.RUNTIME_CONFIG_RESOURCE.equals(name)) {
                    return new ByteArrayInputStream(cfgBytes);
                }
                return null;
            }
        };
        DelegateFactoryResolver.ResolutionResult fromCl = DelegateFactoryResolver.resolveFromClassLoader(mockCl);
        assertEquals(DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE, fromCl.source);
        assertEquals("com.asaforge.sandbox.basic.SandboxBasicComponentFactory", fromCl.className);
    }

    @Test
    public void failsClosedOnMalformedJsonAndNonStringDelegateField() {
        DelegateFactoryResolver.ResolutionResult rBroken = DelegateFactoryResolver.resolveFromJsonText("{not_valid_json");
        assertEquals(DelegateFactoryResolver.ResolutionSource.CONFIG_MALFORMED, rBroken.source);
        assertTrue(rBroken.isFailure());
        assertNull(rBroken.className);

        DelegateFactoryResolver.ResolutionResult rEmpty = DelegateFactoryResolver.resolveFromJsonText("   ");
        assertEquals(DelegateFactoryResolver.ResolutionSource.CONFIG_MALFORMED, rEmpty.source);
        assertTrue(rEmpty.isFailure());

        DelegateFactoryResolver.ResolutionResult rWrongType = DelegateFactoryResolver.resolveFromJsonText("{\"delegateFactory\":123}");
        assertEquals(DelegateFactoryResolver.ResolutionSource.CONFIG_MALFORMED, rWrongType.source);
        assertTrue(rWrongType.isFailure());
    }
}
