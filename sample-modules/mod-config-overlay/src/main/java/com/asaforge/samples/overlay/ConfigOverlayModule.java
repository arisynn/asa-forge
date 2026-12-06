package com.asaforge.samples.overlay;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import org.json.JSONObject;

/**
 * Clean-room Module #2: reads its own defaults.json via attached Application.getAssets()
 * and mounts a zero-permission floating badge directly inside the target Activity's decor content.
 */
public class ConfigOverlayModule implements AsaModuleEntry {
    private volatile String badgeLabel = "ASA FORGE • OVERLAY ACTIVE";
    private volatile String summary = "not-initialized";

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        String rawCfg = context.readDefaultConfigJson();
        if (rawCfg != null) {
            try {
                JSONObject obj = new JSONObject(rawCfg);
                badgeLabel = obj.optString("badgeText", badgeLabel);
            } catch (Throwable ignored) {}
        }
        summary = "configLoaded=" + (rawCfg != null) + " | badge='" + badgeLabel + "' | api=v" + context.getAsaApiVersion();
        context.logInfo("Initialized cleanly: " + summary);
    }

    @Override
    public void onActivityCreated(final Activity activity, final AsaBridgeContext context) {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    ViewGroup decorContent = activity.findViewById(android.R.id.content);
                    if (!(decorContent instanceof FrameLayout)) return;
                    TextView pill = new TextView(activity);
                    pill.setText(badgeLabel);
                    pill.setTextSize(11f);
                    pill.setTypeface(null, Typeface.BOLD);
                    pill.setTextColor(Color.parseColor("#F5E9FF"));
                    int hPad = (int) (14 * activity.getResources().getDisplayMetrics().density);
                    int vPad = (int) (7 * activity.getResources().getDisplayMetrics().density);
                    pill.setPadding(hPad, vPad, hPad, vPad);

                    GradientDrawable bg = new GradientDrawable();
                    bg.setColor(Color.parseColor("#CC140E26"));
                    bg.setStroke((int) (1.5f * activity.getResources().getDisplayMetrics().density), Color.parseColor("#8D38FC"));
                    bg.setCornerRadius(24 * activity.getResources().getDisplayMetrics().density);
                    pill.setBackground(bg);

                    FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.END
                    );
                    int m = (int) (18 * activity.getResources().getDisplayMetrics().density);
                    lp.setMargins(m, m, m, m * 2);
                    decorContent.addView(pill, lp);
                } catch (Throwable t) {
                    context.logError("Overlay pill attach failed", t);
                }
            }
        });
    }

    @Override
    public String getDiagnosticSummary() {
        return summary;
    }
}
