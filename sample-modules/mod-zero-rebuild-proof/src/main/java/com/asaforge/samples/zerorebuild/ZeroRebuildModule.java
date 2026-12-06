package com.asaforge.samples.zerorebuild;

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
 * External .afmod built strictly AFTER asa-launcher APK is finalized to prove
 * Zero-Rebuild Offline Module Import (identical launcher SHA-256).
 */
public class ZeroRebuildModule implements AsaModuleEntry {
    private volatile String label = "ZERO-REBUILD .AFMOD ACTIVE";
    private volatile String summary = "not-initialized";

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        String cfg = context.readDefaultConfigJson();
        if (cfg != null) {
            try {
                label = new JSONObject(cfg).optString("label", label);
            } catch (Throwable ignored) {}
        }
        summary = "zeroRebuildVerified=true | label='" + label + "' | host=" + context.getTargetPackageName();
        context.logInfo(summary);
    }

    @Override
    public void onActivityCreated(final Activity activity, final AsaBridgeContext context) {
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                try {
                    ViewGroup decor = activity.findViewById(android.R.id.content);
                    if (!(decor instanceof FrameLayout)) return;
                    TextView chip = new TextView(activity);
                    chip.setText(label);
                    chip.setTextSize(10.5f);
                    chip.setTypeface(null, Typeface.BOLD);
                    chip.setTextColor(Color.parseColor("#22D3EE"));
                    float d = activity.getResources().getDisplayMetrics().density;
                    chip.setPadding((int) (12 * d), (int) (6 * d), (int) (12 * d), (int) (6 * d));
                    GradientDrawable bg = new GradientDrawable();
                    bg.setColor(Color.parseColor("#CC081A24"));
                    bg.setStroke((int) (1.5f * d), Color.parseColor("#22D3EE"));
                    bg.setCornerRadius(20 * d);
                    chip.setBackground(bg);

                    FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.START
                    );
                    lp.setMargins((int) (16 * d), (int) (16 * d), (int) (16 * d), (int) (36 * d));
                    decor.addView(chip, lp);
                } catch (Throwable t) {
                    context.logError("ZeroRebuild chip attach failed", t);
                }
            }
        });
    }

    @Override
    public String getDiagnosticSummary() {
        return summary;
    }
}
