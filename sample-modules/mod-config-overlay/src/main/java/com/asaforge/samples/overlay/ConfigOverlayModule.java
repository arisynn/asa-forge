package com.asaforge.samples.overlay;

import android.app.Activity;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.TextView;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

import org.json.JSONObject;

import java.util.WeakHashMap;

/**
 * Reference Declarative Overlay Module:
 * - Backward-compatible with API v1 defaults.json (badgeText pill with clean Activity teardown).
 * - On API v2, if defaults.json contains a declarative "overlay" object, registers it directly
 *   with AsaDeclarativeOverlayHost (zero SYSTEM_ALERT_WINDOW, zero game-specific hardcoding).
 */
public class ConfigOverlayModule implements AsaModuleEntry {
    private volatile String badgeLabel = "ASA FORGE • OVERLAY ACTIVE";
    private volatile boolean declarativeRegistered = false;
    private volatile String summary = "not-initialized";
    private final WeakHashMap<Activity, View> attachedPills = new WeakHashMap<>();

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        String rawCfg = context.readDefaultConfigJson();
        if (rawCfg != null) {
            try {
                JSONObject obj = new JSONObject(rawCfg);
                badgeLabel = obj.optString("badgeText", badgeLabel);
                JSONObject overlaySchema = obj.optJSONObject("overlay");
                if (overlaySchema != null && context.getAsaApiVersion() >= 2) {
                    declarativeRegistered = context.registerDeclarativeOverlay(overlaySchema.toString());
                }
            } catch (Throwable ignored) {}
        }
        summary = "configLoaded=" + (rawCfg != null)
            + " | declarative=" + declarativeRegistered
            + " | badge='" + badgeLabel + "' | api=v" + context.getAsaApiVersion();
        context.logInfo("Initialized cleanly: " + summary);
    }

    @Override
    public void onActivityCreated(final Activity activity, final AsaBridgeContext context) {
        if (declarativeRegistered) return; // Managed by AsaDeclarativeOverlayHost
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
                    float d = activity.getResources().getDisplayMetrics().density;
                    pill.setPadding((int) (14 * d), (int) (7 * d), (int) (14 * d), (int) (7 * d));

                    GradientDrawable bg = new GradientDrawable();
                    bg.setColor(Color.parseColor("#CC140E26"));
                    bg.setStroke((int) (1.5f * d), Color.parseColor("#8D38FC"));
                    bg.setCornerRadius(24 * d);
                    pill.setBackground(bg);

                    FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.END
                    );
                    int m = (int) (18 * d);
                    lp.setMargins(m, m, m, m * 2);
                    decorContent.addView(pill, lp);
                    attachedPills.put(activity, pill);
                } catch (Throwable t) {
                    context.logError("Overlay pill attach failed", t);
                }
            }
        });
    }

    @Override
    public void onActivityDestroyed(Activity activity) {
        View pill = attachedPills.remove(activity);
        if (pill != null && pill.getParent() instanceof ViewGroup) {
            ((ViewGroup) pill.getParent()).removeView(pill);
        }
    }

    @Override
    public String getDiagnosticSummary() {
        return summary;
    }
}
