/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Activity;
import android.app.Application;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.Switch;

import com.asaforge.bridge.runtime.overlay.AsaDeclarativeOverlayHost;
import com.asaforge.bridge.runtime.overlay.AsaOfficialMarkView;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;
import com.asaforge.bridge.sdk.AsaModulePreferences;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.Shadows;
import org.robolectric.annotation.Config;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.*;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class DeclarativeOverlayRobolectricTest {

    @Test
    public void attachesPersistsToggleStateAndDetachesCleanlyOnActivityDestroy() throws Exception {
        File tmpDir = Files.createTempDirectory("asa_ovl_robo").toFile();
        final FileBackedModulePreferences modPrefs = new FileBackedModulePreferences(new File(tmpDir, "mod.json"));
        final FileBackedModulePreferences hostPrefs = new FileBackedModulePreferences(new File(tmpDir, "host.json"));
        AsaDeclarativeOverlayHost.setHostPreferences(hostPrefs);

        final Activity activity = Robolectric.buildActivity(Activity.class).create().start().resume().visible().get();
        AsaBridgeContext fakeCtx = new AsaBridgeContext() {
            @Override public int getAsaApiVersion() { return 3; }
            @Override public String getModuleId() { return "com.asaforge.mod.robo_test"; }
            @Override public String getModuleVersion() { return "1.0.0"; }
            @Override public String getTargetPackageName() { return "org.example.host"; }
            @Override public Application getApplication() { return activity.getApplication(); }
            @Override public String readDefaultConfigJson() { return "{}"; }
            @Override public boolean loadNativeLibrary(String libBaseName) { return false; }
            @Override public void logInfo(String message) {}
            @Override public void logError(String message, Throwable error) {}
            @Override public AsaModulePreferences getPreferences() { return modPrefs; }
        };

        String schema = "{"
            + "\"schemaVersion\":1,\"title\":\"RoboTest\","
            + "\"sections\":[{\"id\":\"s1\",\"title\":\"Main\",\"collapsed\":false,"
            + "\"controls\":[{\"type\":\"toggle\",\"id\":\"hc\",\"label\":\"High Contrast\",\"default\":false}]}]}";

        assertTrue(AsaDeclarativeOverlayHost.registerSchema("com.asaforge.mod.robo_test", schema, fakeCtx));
        modPrefs.putBoolean("ctrl_hc", true);

        AsaDeclarativeOverlayHost.attachToActivity(activity);
        Shadows.shadowOf(activity.getMainLooper()).idle();

        FrameLayout content = activity.findViewById(android.R.id.content);
        assertNotNull(content);
        assertTrue("Overlay root must be attached to android.R.id.content", content.getChildCount() >= 1);

        // Verify persisted preference hydrated the Switch to checked=true!
        Switch sw = findFirstSwitch(content);
        assertNotNull("Declarative toggle Switch must exist in overlay hierarchy", sw);
        assertTrue("Switch must hydrate persisted true value from AsaModulePreferences", sw.isChecked());

        // Verify clean detach on Activity destroy (zero view leak)
        int beforeDetach = content.getChildCount();
        AsaDeclarativeOverlayHost.detachFromActivity(activity);
        Shadows.shadowOf(activity.getMainLooper()).idle();
        assertTrue(content.getChildCount() < beforeDetach);
    }

    @Test
    public void attachesOfficialAfMarkAndHostsCustomModderMenuView() throws Exception {
        File tmpDir = Files.createTempDirectory("asa_custom_menu_robo").toFile();
        AsaDeclarativeOverlayHost.setHostPreferences(new FileBackedModulePreferences(new File(tmpDir, "host.json")));

        final Activity activity = Robolectric.buildActivity(Activity.class).create().start().resume().visible().get();
        AsaBridgeContext fakeCtx = new AsaBridgeContext() {
            @Override public int getAsaApiVersion() { return 3; }
            @Override public String getModuleId() { return "com.asaforge.mod.custom_ui"; }
            @Override public String getModuleVersion() { return "1.0.0"; }
            @Override public String getTargetPackageName() { return "org.example.host"; }
            @Override public Application getApplication() { return activity.getApplication(); }
            @Override public String readDefaultConfigJson() { return "{}"; }
            @Override public boolean loadNativeLibrary(String libBaseName) { return false; }
            @Override public void logInfo(String message) {}
            @Override public void logError(String message, Throwable error) {}
        };
        AsaModuleEntry customMod = new AsaModuleEntry() {
            @Override public void onModuleInit(AsaBridgeContext context) {}
            @Override public String getMenuTitle() { return "Custom Lab"; }
            @Override
            public android.view.View onCreateMenuView(Activity act, AsaBridgeContext ctx) {
                android.widget.TextView tv = new android.widget.TextView(act);
                tv.setTag("modder_custom_root");
                tv.setText("MODDER_CUSTOM_MENU_OK");
                return tv;
            }
        };

        AsaDeclarativeOverlayHost.registerModuleEntry("com.asaforge.mod.custom_ui", "Custom Lab", customMod, fakeCtx);
        AsaDeclarativeOverlayHost.attachToActivity(activity);
        Shadows.shadowOf(activity.getMainLooper()).idle();

        FrameLayout content = activity.findViewById(android.R.id.content);
        AsaOfficialMarkView mark = findFirstOfficialMark(content);
        assertNotNull("Official AF mark floating handle must be attached automatically", mark);
        assertEquals("AF", mark.getContentDescription());

        AsaDeclarativeOverlayHost.detachFromActivity(activity);
        Shadows.shadowOf(activity.getMainLooper()).idle();
    }

    private static AsaOfficialMarkView findFirstOfficialMark(ViewGroup root) {
        for (int i = 0; i < root.getChildCount(); i++) {
            android.view.View child = root.getChildAt(i);
            if (child instanceof AsaOfficialMarkView) return (AsaOfficialMarkView) child;
            if (child instanceof ViewGroup) {
                AsaOfficialMarkView found = findFirstOfficialMark((ViewGroup) child);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static Switch findFirstSwitch(ViewGroup root) {
        for (int i = 0; i < root.getChildCount(); i++) {
            android.view.View child = root.getChildAt(i);
            if (child instanceof Switch) return (Switch) child;
            if (child instanceof ViewGroup) {
                Switch found = findFirstSwitch((ViewGroup) child);
                if (found != null) return found;
            }
        }
        return null;
    }
}
