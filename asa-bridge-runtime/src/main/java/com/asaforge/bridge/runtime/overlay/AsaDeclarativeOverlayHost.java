/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime.overlay;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Switch;
import android.widget.TextView;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaCommandCallback;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * Generic, game-agnostic Activity-scoped Declarative Overlay SDK (ZERO SYSTEM_ALERT_WINDOW).
 * Renders toggle, button, slider, searchable_list, number_input, text_input, and collapsible_section
 * purely from module-provided JSON schemas, with draggable AF pill, minimize/restore, portrait &
 * landscape responsive sizing, and zero-leak cleanup on Activity destroy.
 */
public final class AsaDeclarativeOverlayHost {
    private static final int BG_OBSIDIAN = Color.parseColor("#EC0A0816");
    private static final int SURFACE_CARD = Color.parseColor("#161228");
    private static final int SURFACE_ELEVATED = Color.parseColor("#211A3B");
    private static final int STROKE_SUBTLE = Color.parseColor("#382B63");
    private static final int VIOLET_PRIMARY = Color.parseColor("#8D38FC");
    private static final int LILAC_SOFT = Color.parseColor("#DDBCFC");
    private static final int TEXT_PRIMARY = Color.parseColor("#F5E9FF");
    private static final int TEXT_SECONDARY = Color.parseColor("#A99EC4");
    private static final int EMERALD_OK = Color.parseColor("#10B981");
    private static final int ROSE_ERR = Color.parseColor("#F43F5E");

    private static final class RegisteredPanel {
        final String moduleId;
        final String title;
        final JSONObject schema;
        final AsaBridgeContext context;

        RegisteredPanel(String moduleId, String title, JSONObject schema, AsaBridgeContext context) {
            this.moduleId = moduleId;
            this.title = title;
            this.schema = schema;
            this.context = context;
        }
    }

    private static final Map<String, RegisteredPanel> panels = new LinkedHashMap<>();
    private static final WeakHashMap<Activity, View> attachedRoots = new WeakHashMap<>();
    private static volatile boolean panelExpanded = false;
    private static volatile int selectedTabIdx = 0;

    private AsaDeclarativeOverlayHost() {}

    public static synchronized boolean registerSchema(String moduleId, String schemaJson, AsaBridgeContext ctx) {
        if (moduleId == null || schemaJson == null || ctx == null) return false;
        try {
            JSONObject obj = new JSONObject(schemaJson);
            String title = obj.optString("title", moduleId);
            panels.put(moduleId, new RegisteredPanel(moduleId, title, obj, ctx));
            return true;
        } catch (Throwable t) {
            ctx.logError("Invalid declarative overlay schema", t);
            return false;
        }
    }

    public static synchronized boolean hasRegisteredPanels() {
        return !panels.isEmpty();
    }

    public static void ensureAttached(final Activity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        if (!hasRegisteredPanels()) return;
        ViewGroup content = activity.findViewById(android.R.id.content);
        if (!(content instanceof FrameLayout)) return;
        View existing;
        synchronized (AsaDeclarativeOverlayHost.class) {
            existing = attachedRoots.get(activity);
        }
        if (existing != null && existing.getParent() == content) {
            existing.bringToFront();
            return;
        }
        attachToActivity(activity);
    }

    public static void attachToActivity(final Activity activity) {
        if (activity == null || activity.isFinishing()) return;
        final List<RegisteredPanel> snapshot;
        synchronized (AsaDeclarativeOverlayHost.class) {
            if (panels.isEmpty()) return;
            snapshot = new ArrayList<>(panels.values());
        }

        final Runnable attachTask = new Runnable() {
            @Override
            public void run() {
                if (activity.isFinishing() || activity.isDestroyed()) return;
                detachImmediate(activity);

                ViewGroup content = activity.findViewById(android.R.id.content);
                if (!(content instanceof FrameLayout)) return;

                final float d = activity.getResources().getDisplayMetrics().density;
                final DisplayMetrics dm = activity.getResources().getDisplayMetrics();

                final FrameLayout overlayLayer = new FrameLayout(activity);
                overlayLayer.setClickable(false);
                overlayLayer.setFocusable(false);
                overlayLayer.setElevation(dp(d, 16));
                overlayLayer.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT
                ));

                // 1. Draggable Minimized AF Pill Handle
                final TextView fab = new TextView(activity);
                fab.setText("AF • " + snapshot.size());
                fab.setTextSize(11.5f);
                fab.setTypeface(null, Typeface.BOLD);
                fab.setTextColor(TEXT_PRIMARY);
                fab.setGravity(Gravity.CENTER);
                fab.setPadding(dp(d, 14), dp(d, 9), dp(d, 14), dp(d, 9));
                fab.setBackground(pillBg(Color.parseColor("#E61A1230"), VIOLET_PRIMARY, dp(d, 22)));
                final FrameLayout.LayoutParams fabLp = new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    Gravity.TOP | Gravity.START
                );
                fabLp.leftMargin = Math.max(dp(d, 12), dm.widthPixels - dp(d, 96));
                fabLp.topMargin = dp(d, 68);
                fab.setLayoutParams(fabLp);

                // 2. Expandable Responsive Panel (Portrait & Landscape aware)
                final int maxPanelW = Math.min(dp(d, 340), (int) (dm.widthPixels * 0.88f));
                final int maxPanelH = Math.min(dp(d, 460), (int) (dm.heightPixels * 0.76f));

                final LinearLayout panel = new LinearLayout(activity);
                panel.setOrientation(LinearLayout.VERTICAL);
                panel.setBackground(pillBg(BG_OBSIDIAN, STROKE_SUBTLE, dp(d, 18)));
                panel.setPadding(dp(d, 12), dp(d, 12), dp(d, 12), dp(d, 12));
                final FrameLayout.LayoutParams panelLp = new FrameLayout.LayoutParams(
                    maxPanelW,
                    maxPanelH,
                    Gravity.CENTER
                );
                panel.setLayoutParams(panelLp);
                panel.setVisibility(panelExpanded ? View.VISIBLE : View.GONE);
                fab.setVisibility(panelExpanded ? View.GONE : View.VISIBLE);

                // Panel Header (Draggable title bar + Minimize button)
                final LinearLayout header = new LinearLayout(activity);
                header.setOrientation(LinearLayout.HORIZONTAL);
                header.setGravity(Gravity.CENTER_VERTICAL);
                header.setPadding(dp(d, 4), 0, dp(d, 4), dp(d, 8));

                TextView brandTitle = new TextView(activity);
                brandTitle.setText("ASA FORGE OVERLAY");
                brandTitle.setTextSize(12f);
                brandTitle.setTypeface(null, Typeface.BOLD);
                brandTitle.setLetterSpacing(0.08f);
                brandTitle.setTextColor(LILAC_SOFT);
                brandTitle.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                header.addView(brandTitle);

                TextView minBtn = new TextView(activity);
                minBtn.setText("Minimize");
                minBtn.setTextSize(11f);
                minBtn.setTypeface(null, Typeface.BOLD);
                minBtn.setTextColor(TEXT_PRIMARY);
                minBtn.setPadding(dp(d, 10), dp(d, 5), dp(d, 10), dp(d, 5));
                minBtn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
                minBtn.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        panelExpanded = false;
                        panel.setVisibility(View.GONE);
                        fab.setVisibility(View.VISIBLE);
                    }
                });
                header.addView(minBtn);
                panel.addView(header);

                // Live Command Feedback Status Line
                final TextView statusLine = new TextView(activity);
                statusLine.setText("Ready • Activity-scoped (0 overlay permission)");
                statusLine.setTextSize(10.5f);
                statusLine.setTextColor(TEXT_SECONDARY);
                statusLine.setPadding(dp(d, 8), dp(d, 5), dp(d, 8), dp(d, 5));
                statusLine.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 8)));
                LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                );
                stLp.bottomMargin = dp(d, 8);
                statusLine.setLayoutParams(stLp);
                panel.addView(statusLine);

                // Module Tab Switcher (when >= 1 modules registered)
                final LinearLayout tabRow = new LinearLayout(activity);
                tabRow.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams trLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                );
                trLp.bottomMargin = dp(d, 8);
                tabRow.setLayoutParams(trLp);
                panel.addView(tabRow);

                final LinearLayout bodyCol = new LinearLayout(activity);
                bodyCol.setOrientation(LinearLayout.VERTICAL);
                ScrollView scroll = new ScrollView(activity);
                scroll.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    0,
                    1f
                ));
                scroll.addView(bodyCol);
                panel.addView(scroll);

                final Runnable renderTab = new Runnable() {
                    @Override
                    public void run() {
                        if (selectedTabIdx >= snapshot.size()) selectedTabIdx = 0;
                        tabRow.removeAllViews();
                        for (int i = 0; i < snapshot.size(); i++) {
                            final int idx = i;
                            RegisteredPanel p = snapshot.get(i);
                            TextView tab = new TextView(activity);
                            tab.setText(p.title);
                            tab.setTextSize(11f);
                            tab.setTypeface(null, Typeface.BOLD);
                            tab.setGravity(Gravity.CENTER);
                            boolean sel = (i == selectedTabIdx);
                            tab.setTextColor(sel ? TEXT_PRIMARY : TEXT_SECONDARY);
                            tab.setPadding(dp(d, 8), dp(d, 6), dp(d, 8), dp(d, 6));
                            tab.setBackground(pillBg(
                                sel ? VIOLET_PRIMARY : SURFACE_CARD,
                                sel ? VIOLET_PRIMARY : STROKE_SUBTLE,
                                dp(d, 9)
                            ));
                            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f
                            );
                            if (i < snapshot.size() - 1) tlp.rightMargin = dp(d, 5);
                            tab.setLayoutParams(tlp);
                            tab.setOnClickListener(new View.OnClickListener() {
                                @Override
                                public void onClick(View v) {
                                    selectedTabIdx = idx;
                                    run();
                                }
                            });
                            tabRow.addView(tab);
                        }
                        bodyCol.removeAllViews();
                        renderSchemaControls(activity, snapshot.get(selectedTabIdx), bodyCol, statusLine, d);
                    }
                };
                renderTab.run();

                // Draggable touch handler on floating pill (click vs drag slop = 8dp)
                final float slop = 8f * d;
                fab.setOnTouchListener(new View.OnTouchListener() {
                    float downX, downY;
                    int origLeft, origTop;
                    boolean dragged;

                    @Override
                    public boolean onTouch(View v, MotionEvent ev) {
                        switch (ev.getActionMasked()) {
                            case MotionEvent.ACTION_DOWN:
                                downX = ev.getRawX();
                                downY = ev.getRawY();
                                origLeft = fabLp.leftMargin;
                                origTop = fabLp.topMargin;
                                dragged = false;
                                return true;
                            case MotionEvent.ACTION_MOVE:
                                float dx = ev.getRawX() - downX;
                                float dy = ev.getRawY() - downY;
                                if (!dragged && (Math.abs(dx) > slop || Math.abs(dy) > slop)) {
                                    dragged = true;
                                }
                                if (dragged) {
                                    int maxX = Math.max(0, overlayLayer.getWidth() - v.getWidth());
                                    int maxY = Math.max(0, overlayLayer.getHeight() - v.getHeight());
                                    fabLp.leftMargin = clamp((int) (origLeft + dx), 0, maxX);
                                    fabLp.topMargin = clamp((int) (origTop + dy), 0, maxY);
                                    v.setLayoutParams(fabLp);
                                }
                                return true;
                            case MotionEvent.ACTION_UP:
                                if (!dragged) {
                                    panelExpanded = true;
                                    fab.setVisibility(View.GONE);
                                    panel.setVisibility(View.VISIBLE);
                                }
                                return true;
                            default:
                                return false;
                        }
                    }
                });

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    overlayLayer.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
                        @Override
                        public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                            return insets;
                        }
                    });
                }

                overlayLayer.addView(fab);
                overlayLayer.addView(panel);
                content.addView(overlayLayer);
                overlayLayer.bringToFront();
                synchronized (AsaDeclarativeOverlayHost.class) {
                    attachedRoots.put(activity, overlayLayer);
                }
            }
        };

        View decor = activity.getWindow() != null ? activity.getWindow().getDecorView() : null;
        if (decor != null) {
            decor.post(attachTask);
        } else {
            activity.runOnUiThread(attachTask);
        }
    }

    public static void detachFromActivity(final Activity activity) {
        if (activity == null) return;
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                detachImmediate(activity);
            }
        });
    }

    private static void detachImmediate(Activity activity) {
        View existing;
        synchronized (AsaDeclarativeOverlayHost.class) {
            existing = attachedRoots.remove(activity);
        }
        if (existing != null && existing.getParent() instanceof ViewGroup) {
            ((ViewGroup) existing.getParent()).removeView(existing);
        }
    }

    private static void renderSchemaControls(
        final Activity activity,
        final RegisteredPanel rp,
        LinearLayout body,
        final TextView statusLine,
        final float d
    ) {
        JSONArray sections = rp.schema.optJSONArray("sections");
        if (sections == null) return;

        for (int s = 0; s < sections.length(); s++) {
            JSONObject sec = sections.optJSONObject(s);
            if (sec == null) continue;
            final String secTitle = sec.optString("title", "Section");
            final boolean initialCollapsed = sec.optBoolean("collapsed", false);

            LinearLayout secCard = new LinearLayout(activity);
            secCard.setOrientation(LinearLayout.VERTICAL);
            secCard.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 12)));
            secCard.setPadding(dp(d, 10), dp(d, 8), dp(d, 10), dp(d, 8));
            LinearLayout.LayoutParams scLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            );
            scLp.bottomMargin = dp(d, 8);
            secCard.setLayoutParams(scLp);

            final LinearLayout controlsBox = new LinearLayout(activity);
            controlsBox.setOrientation(LinearLayout.VERTICAL);
            controlsBox.setVisibility(initialCollapsed ? View.GONE : View.VISIBLE);

            final TextView secHeader = new TextView(activity);
            secHeader.setText((initialCollapsed ? "▸ " : "▾ ") + secTitle);
            secHeader.setTextSize(12f);
            secHeader.setTypeface(null, Typeface.BOLD);
            secHeader.setTextColor(LILAC_SOFT);
            secHeader.setPadding(0, dp(d, 2), 0, dp(d, 4));
            secHeader.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    boolean nowVisible = controlsBox.getVisibility() != View.VISIBLE;
                    controlsBox.setVisibility(nowVisible ? View.VISIBLE : View.GONE);
                    secHeader.setText((nowVisible ? "▾ " : "▸ ") + secTitle);
                }
            });
            secCard.addView(secHeader);
            secCard.addView(controlsBox);

            JSONArray controls = sec.optJSONArray("controls");
            if (controls != null) {
                for (int c = 0; c < controls.length(); c++) {
                    JSONObject ctrl = controls.optJSONObject(c);
                    if (ctrl != null) {
                        addControlView(activity, rp.context, ctrl, controlsBox, statusLine, d);
                    }
                }
            }
            body.addView(secCard);
        }
    }

    private static void addControlView(
        final Activity activity,
        final AsaBridgeContext ctx,
        final JSONObject ctrl,
        LinearLayout parent,
        final TextView statusLine,
        final float d
    ) {
        final String type = ctrl.optString("type", "button");
        final String id = ctrl.optString("id", "ctrl");
        final String label = ctrl.optString("label", id);
        final String command = ctrl.optString("command", "");
        final String key = ctrl.optString("payloadKey", "value");
        final String extraField = ctrl.optString("extraKey", "");
        final String extraVal = ctrl.optString("extraValue", "");

        if ("toggle".equals(type)) {
            LinearLayout row = new LinearLayout(activity);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(d, 4), 0, dp(d, 4));

            TextView tv = new TextView(activity);
            tv.setText(label);
            tv.setTextSize(12f);
            tv.setTextColor(TEXT_PRIMARY);
            tv.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            Switch sw = new Switch(activity);
            sw.setChecked(ctrl.optBoolean("default", false));
            sw.setThumbTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
            sw.setTrackTintList(ColorStateList.valueOf(SURFACE_ELEVATED));
            sw.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(android.widget.CompoundButton buttonView, boolean isChecked) {
                    sendCommand(activity, ctx, command, buildPayload(key, isChecked, extraField, extraVal), statusLine);
                }
            });
            row.addView(tv);
            row.addView(sw);
            parent.addView(row);
        } else if ("button".equals(type)) {
            TextView btn = new TextView(activity);
            btn.setText(label);
            btn.setTextSize(12f);
            btn.setTypeface(null, Typeface.BOLD);
            btn.setTextColor(TEXT_PRIMARY);
            btn.setGravity(Gravity.CENTER);
            btn.setPadding(dp(d, 10), dp(d, 8), dp(d, 10), dp(d, 8));
            btn.setBackground(pillBg(VIOLET_PRIMARY, VIOLET_PRIMARY, dp(d, 10)));
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            blp.topMargin = dp(d, 4);
            blp.bottomMargin = dp(d, 4);
            btn.setLayoutParams(blp);
            btn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    String staticPayload = ctrl.optString("payload", "{}");
                    sendCommand(activity, ctx, command, staticPayload, statusLine);
                }
            });
            parent.addView(btn);
        } else if ("slider".equals(type)) {
            final double minVal = ctrl.optDouble("min", 0.0);
            final double maxVal = ctrl.optDouble("max", 100.0);
            final double step = Math.max(0.01, ctrl.optDouble("step", 1.0));
            final double defVal = ctrl.optDouble("default", minVal);
            final int stepsCount = Math.max(1, (int) Math.round((maxVal - minVal) / step));

            final TextView lbl = new TextView(activity);
            lbl.setText(String.format(Locale.US, "%s: %.2f", label, defVal));
            lbl.setTextSize(11.5f);
            lbl.setTextColor(TEXT_PRIMARY);
            lbl.setPadding(0, dp(d, 4), 0, dp(d, 2));

            SeekBar sb = new SeekBar(activity);
            sb.setMax(stepsCount);
            sb.setProgress(clamp((int) Math.round((defVal - minVal) / step), 0, stepsCount));
            sb.setProgressTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
            sb.setThumbTintList(ColorStateList.valueOf(LILAC_SOFT));
            sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
                @Override
                public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
                    double v = minVal + progress * step;
                    lbl.setText(String.format(Locale.US, "%s: %.2f", label, v));
                }
                @Override public void onStartTrackingTouch(SeekBar seekBar) {}
                @Override
                public void onStopTrackingTouch(SeekBar seekBar) {
                    double v = minVal + seekBar.getProgress() * step;
                    sendCommand(activity, ctx, command, buildPayload(key, v, extraField, extraVal), statusLine);
                }
            });
            parent.addView(lbl);
            parent.addView(sb);
        } else if ("number_input".equals(type) || "text_input".equals(type)) {
            LinearLayout row = new LinearLayout(activity);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(d, 4), 0, dp(d, 4));

            final EditText et = new EditText(activity);
            et.setHint(label);
            et.setHintTextColor(TEXT_SECONDARY);
            et.setText(ctrl.optString("default", ""));
            et.setTextSize(12f);
            et.setTextColor(TEXT_PRIMARY);
            et.setSingleLine(true);
            et.setPadding(dp(d, 9), dp(d, 6), dp(d, 9), dp(d, 6));
            et.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 8)));
            if ("number_input".equals(type)) {
                et.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_FLAG_DECIMAL);
            }
            LinearLayout.LayoutParams elp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            elp.rightMargin = dp(d, 6);
            et.setLayoutParams(elp);

            TextView go = new TextView(activity);
            go.setText("Apply");
            go.setTextSize(11.5f);
            go.setTypeface(null, Typeface.BOLD);
            go.setTextColor(TEXT_PRIMARY);
            go.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
            go.setBackground(pillBg(VIOLET_PRIMARY, VIOLET_PRIMARY, dp(d, 8)));
            go.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    String txt = et.getText().toString().trim();
                    Object val = txt;
                    if ("number_input".equals(type)) {
                        try { val = Double.parseDouble(txt); } catch (Throwable ignored) { val = 0; }
                    }
                    sendCommand(activity, ctx, command, buildPayload(key, val, extraField, extraVal), statusLine);
                }
            });
            row.addView(et);
            row.addView(go);
            parent.addView(row);
        } else if ("searchable_list".equals(type)) {
            final JSONArray items = ctrl.optJSONArray("items");
            if (items == null) return;

            final EditText search = new EditText(activity);
            search.setHint("Search " + label + "...");
            search.setHintTextColor(TEXT_SECONDARY);
            search.setTextSize(12f);
            search.setTextColor(TEXT_PRIMARY);
            search.setSingleLine(true);
            search.setPadding(dp(d, 9), dp(d, 6), dp(d, 9), dp(d, 6));
            search.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 8)));
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            slp.topMargin = dp(d, 4);
            slp.bottomMargin = dp(d, 5);
            search.setLayoutParams(slp);
            parent.addView(search);

            final LinearLayout listBox = new LinearLayout(activity);
            listBox.setOrientation(LinearLayout.VERTICAL);
            parent.addView(listBox);

            final Runnable filterList = new Runnable() {
                @Override
                public void run() {
                    String q = search.getText().toString().trim().toLowerCase(Locale.US);
                    listBox.removeAllViews();
                    int shown = 0;
                    for (int i = 0; i < items.length() && shown < 10; i++) {
                        JSONObject it = items.optJSONObject(i);
                        if (it == null) continue;
                        final String itemId = it.optString("id", "");
                        final String itemLabel = it.optString("label", itemId);
                        if (!q.isEmpty() &&
                            !itemLabel.toLowerCase(Locale.US).contains(q) &&
                            !itemId.toLowerCase(Locale.US).contains(q)) {
                            continue;
                        }
                        shown++;
                        TextView itemRow = new TextView(activity);
                        itemRow.setText("+ " + itemLabel);
                        itemRow.setTextSize(11.5f);
                        itemRow.setTextColor(TEXT_PRIMARY);
                        itemRow.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
                        itemRow.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 8)));
                        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                        );
                        ilp.bottomMargin = dp(d, 4);
                        itemRow.setLayoutParams(ilp);
                        itemRow.setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                sendCommand(activity, ctx, command, buildPayload(key, itemId, extraField, extraVal), statusLine);
                            }
                        });
                        listBox.addView(itemRow);
                    }
                }
            };
            filterList.run();
            search.addTextChangedListener(new TextWatcher() {
                @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
                @Override public void onTextChanged(CharSequence s, int start, int before, int count) { filterList.run(); }
                @Override public void afterTextChanged(Editable s) {}
            });
        }
    }

    private static String buildPayload(String key, Object value, String extraKey, String extraVal) {
        try {
            JSONObject obj = new JSONObject();
            obj.put(key, value);
            if (extraKey != null && !extraKey.isEmpty()) {
                obj.put(extraKey, extraVal);
            }
            return obj.toString();
        } catch (Throwable ignored) {
            return "{}";
        }
    }

    private static void sendCommand(
        final Activity activity,
        AsaBridgeContext ctx,
        final String command,
        String payloadJson,
        final TextView statusLine
    ) {
        if (command == null || command.isEmpty()) {
            statusLine.setText("UI updated locally");
            return;
        }
        long reqId = ctx.dispatchHostCommand(command, payloadJson, new AsaCommandCallback() {
            @Override
            public void onCommandResult(final long requestId, final int statusCode, final String resultJson) {
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        statusLine.setTextColor(statusCode == 0 ? EMERALD_OK : ROSE_ERR);
                        String preview = (resultJson != null && resultJson.length() > 72)
                            ? resultJson.substring(0, 72) + "..." : resultJson;
                        statusLine.setText(command + " [" + (statusCode == 0 ? "OK" : "ERR " + statusCode) + "] " + preview);
                    }
                });
            }
        });
        if (reqId < 0) {
            statusLine.setTextColor(ROSE_ERR);
            statusLine.setText("Host command unavailable (code=" + reqId + ")");
        }
    }

    private static GradientDrawable pillBg(int fill, int stroke, int radiusPx) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setStroke(2, stroke);
        g.setCornerRadius(radiusPx);
        return g;
    }

    private static int dp(float d, int v) { return (int) (v * d); }
    private static int clamp(int v, int lo, int hi) { return Math.max(lo, Math.min(hi, v)); }
}
