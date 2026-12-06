/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package org.karisyono.mod.notes_accessibility;

import android.app.Activity;
import android.graphics.Color;
import android.view.View;
import android.view.ViewGroup;
import android.widget.TextView;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import java.nio.charset.StandardCharsets;

/**
 * External AC-16 .afmod targeting org.karisyono.offlinenotes (outside built-in sandboxes).
 * Demonstrates ACCESSIBILITY & UI_CUSTOMIZATION scopes: applies high-contrast accessible typography
 * to the host Activity and registers a Declarative Overlay panel (zero SYSTEM_ALERT_WINDOW).
 */
public class NotesAccessibilityModule implements AsaModuleEntry {
    private volatile boolean overlayReady = false;
    private volatile boolean appliedToActivity = false;

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        byte[] schema = context.readModuleAsset("overlay_schema.json");
        if (schema != null) {
            overlayReady = context.registerDeclarativeOverlay(new String(schema, StandardCharsets.UTF_8));
        }
        context.logInfo("NotesAccessibilityModule initialized (api=v" + context.getAsaApiVersion() + ", overlay=" + overlayReady + ")");
    }

    @Override
    public void onActivityCreated(final Activity activity, AsaBridgeContext context) {
        if (activity == null) return;
        View decor = activity.getWindow() != null ? activity.getWindow().getDecorView() : null;
        if (decor != null) {
            decor.post(new Runnable() {
                @Override
                public void run() {
                    applyAccessibleTypography(activity.findViewById(android.R.id.content));
                    appliedToActivity = true;
                }
            });
        }
    }

    private void applyAccessibleTypography(View v) {
        if (v instanceof TextView) {
            TextView tv = (TextView) v;
            Object tag = tv.getTag();
            if ("notes_title".equals(tag)) {
                tv.setText("Offline Notes • Accessible Mode");
                tv.setTextColor(Color.parseColor("#DDBCFC"));
                tv.setTextSize(26f);
            } else if ("note_item".equals(tag)) {
                tv.setTextSize(18f);
                tv.setTextColor(Color.parseColor("#FFFFFF"));
            }
        } else if (v instanceof ViewGroup) {
            ViewGroup vg = (ViewGroup) v;
            for (int i = 0; i < vg.getChildCount(); i++) {
                applyAccessibleTypography(vg.getChildAt(i));
            }
        }
    }

    @Override
    public String getDiagnosticSummary() {
        return "externalApp=org.karisyono.offlinenotes | overlay=" + overlayReady + " | accessibleUi=" + appliedToActivity;
    }
}
