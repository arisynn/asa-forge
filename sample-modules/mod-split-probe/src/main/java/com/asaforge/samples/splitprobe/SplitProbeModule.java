package com.asaforge.samples.splitprobe;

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

public class SplitProbeModule implements AsaModuleEntry {
    private volatile String summary = "not-initialized";

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        String[] splits = context.getApplication().getApplicationInfo().splitPublicSourceDirs;
        int splitCount = (splits == null) ? 0 : splits.length;
        summary = "multiSplitHostVerified=true | detectedSplits=" + splitCount + " | host=" + context.getTargetPackageName();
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
                    TextView pill = new TextView(activity);
                    pill.setText("MULTI-SPLIT .AFMOD ACTIVE");
                    pill.setTextSize(11f);
                    pill.setTypeface(null, Typeface.BOLD);
                    pill.setTextColor(Color.parseColor("#10B981"));
                    float d = activity.getResources().getDisplayMetrics().density;
                    pill.setPadding((int) (14 * d), (int) (7 * d), (int) (14 * d), (int) (7 * d));
                    GradientDrawable bg = new GradientDrawable();
                    bg.setColor(Color.parseColor("#CC081C15"));
                    bg.setStroke((int) (1.5f * d), Color.parseColor("#10B981"));
                    bg.setCornerRadius(22 * d);
                    pill.setBackground(bg);

                    FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        FrameLayout.LayoutParams.WRAP_CONTENT,
                        Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL
                    );
                    lp.setMargins((int) (16 * d), (int) (16 * d), (int) (16 * d), (int) (36 * d));
                    decor.addView(pill, lp);
                } catch (Throwable t) {
                    context.logError("SplitProbe pill failed", t);
                }
            }
        });
    }

    @Override
    public String getDiagnosticSummary() {
        return summary;
    }
}
