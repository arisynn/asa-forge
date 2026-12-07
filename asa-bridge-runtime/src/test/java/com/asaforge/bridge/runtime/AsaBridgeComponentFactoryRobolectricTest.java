/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.AppComponentFactory;
import android.app.Application;
import android.content.pm.ApplicationInfo;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class AsaBridgeComponentFactoryRobolectricTest {

    public static class TestHostDelegateFactory extends AppComponentFactory {
        static volatile int instantiateClassLoaderCalls = 0;
        static volatile int instantiateApplicationCalls = 0;

        @Override
        public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
            instantiateClassLoaderCalls++;
            return super.instantiateClassLoader(cl, aInfo);
        }

        @Override
        public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
            instantiateApplicationCalls++;
            return super.instantiateApplication(cl, className);
        }
    }

    public static class NotAFactoryClass {
        public NotAFactoryClass() {}
    }

    public static class ThrowingConstructorFactory extends AppComponentFactory {
        public ThrowingConstructorFactory() {
            throw new IllegalArgumentException("Simulated factory constructor crash");
        }
    }

    @Before
    public void setUp() {
        AsaBridgeComponentFactory.resetForTesting();
        AsaRuntimeCoordinator.resetForTesting();
        TestHostDelegateFactory.instantiateClassLoaderCalls = 0;
        TestHostDelegateFactory.instantiateApplicationCalls = 0;
    }

    @After
    public void tearDown() {
        AsaBridgeComponentFactory.resetForTesting();
        AsaRuntimeCoordinator.resetForTesting();
    }

    private static ClassLoader classLoaderWithRuntimeConfig(final String jsonOrNull) {
        return new ClassLoader(AsaBridgeComponentFactoryRobolectricTest.class.getClassLoader()) {
            @Override
            public InputStream getResourceAsStream(String name) {
                if (DelegateFactoryResolver.RUNTIME_CONFIG_RESOURCE.equals(name)) {
                    if (jsonOrNull == null) return null;
                    return new ByteArrayInputStream(jsonOrNull.getBytes(StandardCharsets.UTF_8));
                }
                return super.getResourceAsStream(name);
            }
        };
    }

    @Test
    public void normalBootstrapResolvesExplicitDelegateViaClassLoaderAndRecordsStartupStages() throws Exception {
        String cfg = "{\"schemaVersion\":2,\"delegateFactory\":\"" + TestHostDelegateFactory.class.getName() + "\"}";
        ClassLoader cl = classLoaderWithRuntimeConfig(cfg);
        AsaBridgeComponentFactory factory = new AsaBridgeComponentFactory();

        ApplicationInfo ai = new ApplicationInfo();
        factory.instantiateClassLoader(cl, ai);
        Application app = factory.instantiateApplication(cl, Application.class.getName());

        assertNotNull(app);
        assertEquals(1, TestHostDelegateFactory.instantiateClassLoaderCalls);
        assertEquals(1, TestHostDelegateFactory.instantiateApplicationCalls);
        assertEquals(
            DelegateFactoryResolver.ResolutionSource.CONFIG_CLASSPATH_RESOURCE.name(),
            AsaBridgeComponentFactory.getLastResolutionSource()
        );
        assertEquals(TestHostDelegateFactory.class.getName(), AsaBridgeComponentFactory.getLastResolvedDelegate());

        RuntimeStartupDiagnostics.Snapshot snap = RuntimeStartupDiagnostics.snapshot();
        assertFalse("Normal startup must have zero failure", snap.hasFailure());
        assertEquals(RuntimeStartupDiagnostics.Stage.APPLICATION_CREATED.name(), snap.lastCompletedStage);
        assertTrue(snap.events.size() >= 4);
    }

    @Test
    public void resolvesDelegateDeterministicallyFromApkZipWhenClassLoaderResourceMissing() throws Exception {
        File tmpDir = Files.createTempDirectory("asa_zip_factory_test").toFile();
        File fakeApk = new File(tmpDir, "base.apk");
        String cfg = "{\"schemaVersion\":2,\"delegateFactory\":\"" + TestHostDelegateFactory.class.getName() + "\"}";
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(fakeApk))) {
            zos.putNextEntry(new ZipEntry(DelegateFactoryResolver.RUNTIME_CONFIG_RESOURCE));
            zos.write(cfg.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }

        ClassLoader clNoResource = classLoaderWithRuntimeConfig(null);
        AsaBridgeComponentFactory factory = new AsaBridgeComponentFactory();
        ApplicationInfo ai = new ApplicationInfo();
        ai.sourceDir = fakeApk.getAbsolutePath();

        factory.instantiateClassLoader(clNoResource, ai);
        assertEquals(
            DelegateFactoryResolver.ResolutionSource.CONFIG_APK_ZIP.name(),
            AsaBridgeComponentFactory.getLastResolutionSource()
        );
        assertEquals(TestHostDelegateFactory.class.getName(), AsaBridgeComponentFactory.getLastResolvedDelegate());
        assertEquals(1, TestHostDelegateFactory.instantiateClassLoaderCalls);
    }

    @Test
    public void malformedRuntimeConfigFailsClosedWithFullDiagnostics() {
        ClassLoader cl = classLoaderWithRuntimeConfig("{broken json");
        AsaBridgeComponentFactory factory = new AsaBridgeComponentFactory();
        try {
            factory.instantiateApplication(cl, Application.class.getName());
            fail("Expected fail-closed IllegalStateException on malformed runtime-config.json");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("malformed runtime-config.json"));
        } catch (Exception other) {
            fail("Expected IllegalStateException, got " + other);
        }

        assertEquals(
            DelegateFactoryResolver.ResolutionSource.CONFIG_MALFORMED.name(),
            AsaBridgeComponentFactory.getLastResolutionSource()
        );
        RuntimeStartupDiagnostics.Snapshot snap = RuntimeStartupDiagnostics.snapshot();
        assertTrue(snap.hasFailure());
        assertEquals(RuntimeStartupDiagnostics.Stage.CONFIG_VALIDATED.name(), snap.failedStage);
        assertFalse(snap.failureStackTrace.isEmpty());
    }

    @Test
    public void missingOrInvalidDeclaredDelegateFailsClosedInsteadOfSilentFallback() {
        String[] badConfigs = new String[] {
            "{\"delegateFactory\":\"com.nonexistent.MissingFactory\"}",
            "{\"delegateFactory\":\"" + NotAFactoryClass.class.getName() + "\"}",
            "{\"delegateFactory\":\"" + ThrowingConstructorFactory.class.getName() + "\"}",
            "{\"delegateFactory\":\"com.asaforge.bridge.runtime.AsaBridgeComponentFactory\"}"
        };

        for (String cfg : badConfigs) {
            AsaBridgeComponentFactory.resetForTesting();
            RuntimeStartupDiagnostics.resetForTesting();
            AsaBridgeComponentFactory factory = new AsaBridgeComponentFactory();
            ClassLoader cl = classLoaderWithRuntimeConfig(cfg);
            try {
                factory.instantiateApplication(cl, Application.class.getName());
                fail("Expected fail-closed IllegalStateException for config: " + cfg);
            } catch (IllegalStateException expected) {
                assertTrue(expected.getMessage().contains("AsaBridge fail-closed"));
            } catch (Exception other) {
                fail("Expected IllegalStateException for " + cfg + ", got " + other);
            }
            RuntimeStartupDiagnostics.Snapshot snap = RuntimeStartupDiagnostics.snapshot();
            assertTrue("Failure must be recorded in startup diagnostics for " + cfg, snap.hasFailure());
            assertEquals(RuntimeStartupDiagnostics.Stage.FACTORY_RESOLVED.name(), snap.failedStage);
            assertFalse(AsaBridgeComponentFactory.getLastFailureReason().isEmpty());
        }
    }

    @Test
    public void splitApkPayloadIntegrityVerifierVerifiesBothBaseAndSplitEntries() throws Exception {
        File tmpDir = Files.createTempDirectory("asa_split_integ_robo").toFile();
        File baseApk = new File(tmpDir, "base.apk");
        File splitApk = new File(tmpDir, "split_config.arm64_v8a.apk");

        byte[] baseData = "BASE_PAYLOAD_V224".getBytes(StandardCharsets.UTF_8);
        byte[] splitData = "SPLIT_PAYLOAD_V224".getBytes(StandardCharsets.UTF_8);
        String baseSha = PayloadIntegrityVerifier.sha256Hex(new ByteArrayInputStream(baseData));
        String splitSha = PayloadIntegrityVerifier.sha256Hex(new ByteArrayInputStream(splitData));

        String patchManifestJson = "{\n"
            + "  \"schemaVersion\": 2,\n"
            + "  \"payloadSha256\": {\n"
            + "    \"assets/custom.txt\": \"" + baseSha + "\",\n"
            + "    \"split_config.arm64_v8a.apk:res/raw/added.bin\": \"" + splitSha + "\"\n"
            + "  }\n"
            + "}";

        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(baseApk))) {
            zos.putNextEntry(new ZipEntry("assets/custom.txt"));
            zos.write(baseData);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("assets/asaforge/patch-manifest.json"));
            zos.write(patchManifestJson.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(splitApk))) {
            zos.putNextEntry(new ZipEntry("res/raw/added.bin"));
            zos.write(splitData);
            zos.closeEntry();
        }

        // Verify via EntryStreamProvider matching split-prefixed resolution behavior in PayloadIntegrityVerifier
        final java.util.zip.ZipFile zBase = new java.util.zip.ZipFile(baseApk);
        final java.util.zip.ZipFile zSplit = new java.util.zip.ZipFile(splitApk);
        try {
            PayloadIntegrityVerifier.IntegrityCheckResult ok = PayloadIntegrityVerifier.verifyManifestJson(
                patchManifestJson,
                new PayloadIntegrityVerifier.EntryStreamProvider() {
                    @Override
                    public InputStream openEntry(String apkEntryPath) throws Exception {
                        int c = apkEntryPath.indexOf(':');
                        if (c > 0) {
                            String splitName = apkEntryPath.substring(0, c);
                            String inner = apkEntryPath.substring(c + 1);
                            if ("split_config.arm64_v8a.apk".equals(splitName)) {
                                ZipEntry e = zSplit.getEntry(inner);
                                return e != null ? zSplit.getInputStream(e) : null;
                            }
                            return null;
                        }
                        ZipEntry e = zBase.getEntry(apkEntryPath);
                        return e != null ? zBase.getInputStream(e) : null;
                    }
                }
            );
            assertTrue(ok.isOk());
            assertEquals(2, ok.matchedCount);
        } finally {
            zBase.close();
            zSplit.close();
        }
    }

    @Test
    public void fullActivityLifecycleReachesStartupCompleteAndLogsMissingNativeBridge() {
        Activity activity = Robolectric.buildActivity(Activity.class).create().start().resume().visible().get();
        Application app = activity.getApplication();

        AsaRuntimeCoordinator.ensureInitialized(app, app.getClassLoader());
        AsaRuntimeCoordinator.dispatchActivityCreated(activity);
        AsaRuntimeCoordinator.dispatchActivityResumed(activity);

        RuntimeStartupDiagnostics.Snapshot snap = RuntimeStartupDiagnostics.snapshot();
        assertEquals(RuntimeStartupDiagnostics.Stage.STARTUP_COMPLETE.name(), snap.lastCompletedStage);

        // Missing native library attempt must capture explicit diagnostic error instead of silent success
        boolean loaded = AsaNativeBridge.ensureLoaded();
        assertFalse("libasa_bridge_native is not loaded in Robolectric JVM", loaded);
        assertTrue(AsaNativeBridge.wasLoadAttempted());
        assertFalse("Failed native bridge load must record explicit error diagnostic", AsaNativeBridge.getLastLoadError().isEmpty());

        String diagJson = AsaRuntimeCoordinator.buildRuntimeDiagnosticsJson();
        assertTrue(diagJson.contains("startupLifecycle"));
        assertTrue(diagJson.contains("STARTUP_COMPLETE"));
        assertTrue(diagJson.contains("nativeBridgeError"));
    }
}
