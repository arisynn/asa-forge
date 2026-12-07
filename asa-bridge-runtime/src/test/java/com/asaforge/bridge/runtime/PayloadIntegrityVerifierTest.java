/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

public class PayloadIntegrityVerifierTest {

    @Test
    public void verifiesValidAndDetectsTamperedOrMissingPayloads() throws Exception {
        final byte[] cfgBytes = "{\"schemaVersion\":2}".getBytes(StandardCharsets.UTF_8);
        final byte[] diagBytes = "{\"diagnosticsEnabled\":true}".getBytes(StandardCharsets.UTF_8);
        String cfgSha = PayloadIntegrityVerifier.sha256Hex(new ByteArrayInputStream(cfgBytes));
        String diagSha = PayloadIntegrityVerifier.sha256Hex(new ByteArrayInputStream(diagBytes));

        String manifestJson = "{\n" +
            "  \"schemaVersion\": 1,\n" +
            "  \"payloadSha256\": {\n" +
            "    \"assets/asaforge/runtime-config.json\": \"" + cfgSha + "\",\n" +
            "    \"assets/asaforge/diagnostics-config.json\": \"" + diagSha + "\"\n" +
            "  }\n" +
            "}";

        final Map<String, byte[]> files = new HashMap<>();
        files.put("assets/asaforge/runtime-config.json", cfgBytes);
        files.put("assets/asaforge/diagnostics-config.json", diagBytes);

        PayloadIntegrityVerifier.EntryStreamProvider provider = new PayloadIntegrityVerifier.EntryStreamProvider() {
            @Override
            public InputStream openEntry(String apkEntryPath) {
                byte[] b = files.get(apkEntryPath);
                return b != null ? new ByteArrayInputStream(b) : null;
            }
        };

        // 1. Clean match -> INTEGRITY_OK
        PayloadIntegrityVerifier.IntegrityCheckResult okRes =
            PayloadIntegrityVerifier.verifyManifestJson(manifestJson, provider);
        assertTrue(okRes.isOk());
        assertEquals("INTEGRITY_OK", okRes.status);
        assertEquals(2, okRes.checkedCount);
        assertEquals(2, okRes.matchedCount);
        assertTrue(okRes.missingEntries.isEmpty());
        assertTrue(okRes.mismatchedEntries.isEmpty());

        // 2. Tampered file -> INTEGRITY_MISMATCH
        files.put("assets/asaforge/runtime-config.json", "{\"schemaVersion\":999}".getBytes(StandardCharsets.UTF_8));
        PayloadIntegrityVerifier.IntegrityCheckResult tamperRes =
            PayloadIntegrityVerifier.verifyManifestJson(manifestJson, provider);
        assertFalse(tamperRes.isOk());
        assertEquals("INTEGRITY_MISMATCH", tamperRes.status);
        assertEquals(1, tamperRes.matchedCount);
        assertEquals(1, tamperRes.mismatchedEntries.size());
        assertEquals("assets/asaforge/runtime-config.json", tamperRes.mismatchedEntries.get(0));

        // 3. Missing file -> INTEGRITY_MISMATCH with missingEntries
        files.remove("assets/asaforge/diagnostics-config.json");
        PayloadIntegrityVerifier.IntegrityCheckResult missRes =
            PayloadIntegrityVerifier.verifyManifestJson(manifestJson, provider);
        assertFalse(missRes.isOk());
        assertEquals(1, missRes.missingEntries.size());
        assertEquals("assets/asaforge/diagnostics-config.json", missRes.missingEntries.get(0));

        // 4. Empty manifest -> NO_MANIFEST
        PayloadIntegrityVerifier.IntegrityCheckResult noRes =
            PayloadIntegrityVerifier.verifyManifestJson("", provider);
        assertEquals("NO_MANIFEST", noRes.status);

        // 5. RuntimeDiagnosticsStore includes connectionHealth, diagnosticsConfig & payloadIntegrity
        String diagJson = RuntimeDiagnosticsStore.buildJson(
            "org.example.target",
            "META_INF",
            "androidx.core.app.CoreComponentFactory",
            true,
            "{}",
            Collections.<String>emptyList(),
            Collections.<AsaRuntimeCoordinator.ModuleTelemetry>emptyList(),
            okRes,
            4,
            true,
            3000L,
            "com.asaforge.launcher"
        );
        assertTrue(diagJson.contains("OFFLINE_LOCAL_BRIDGE"));
        assertTrue(diagJson.contains("INTEGRITY_OK"));
        assertTrue(diagJson.contains("diagnosticsConfig"));
    }
}
