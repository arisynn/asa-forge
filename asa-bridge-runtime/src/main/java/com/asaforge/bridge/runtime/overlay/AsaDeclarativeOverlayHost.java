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

import com.asaforge.bridge.runtime.AsaRuntimeCoordinator;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaCommandCallback;
import com.asaforge.bridge.sdk.AsaModuleEntry;
import com.asaforge.bridge.sdk.AsaModulePreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * Generic, game-agnostic Activity-scoped Declarative Overlay SDK v2 (ZERO SYSTEM_ALERT_WINDOW).
 * - Renders toggle, button, slider, searchable_list, number_input, text_input, and collapsible_section
 *   purely from module-provided JSON schemas.
 * - Auto-persists control state via AsaModulePreferences (SDK v3) across app restarts + Reset Defaults.
 * - Remembers draggable AF pill position with magnetic left/right edge snap & panel opacity.
 * - Automatically adapts to Landscape Dual-Pane layout (side tab rail + scrollable controls).
 * - Includes built-in AF Diagnostics & Safe-Mode tab with live module status & command history.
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
    private static final int AMBER_WARN = Color.parseColor("#F59E0B");
    private static final int ROSE_ERR = Color.parseColor("#F43F5E");

    private static final int MAX_CMD_HISTORY = 15;

    private static final class RegisteredPanel {
        final String moduleId;
        final String title;
        final JSONObject schema;
        final AsaModuleEntry moduleEntry;
        final AsaBridgeContext context;

        RegisteredPanel(String moduleId, String title, JSONObject schema, AsaModuleEntry moduleEntry, AsaBridgeContext context) {
            this.moduleId = moduleId;
            this.title = title;
            this.schema = schema;
            this.moduleEntry = moduleEntry;
            this.context = context;
        }
    }

    private static final Map<String, RegisteredPanel> panels = new LinkedHashMap<>();
    private static final WeakHashMap<Activity, View> attachedRoots = new WeakHashMap<>();
    private static final WeakHashMap<Activity, Runnable> dismissActions = new WeakHashMap<>();
    private static final LinkedList<String> commandHistory = new LinkedList<>();
    private static volatile AsaModulePreferences hostPrefs = null;
    private static volatile boolean panelExpanded = false;
    private static volatile int selectedTabIdx = 0;

    private AsaDeclarativeOverlayHost() {}

    public static void setHostPreferences(AsaModulePreferences prefs) {
        hostPrefs = prefs;
    }

    public static synchronized boolean registerSchema(String moduleId, String schemaJson, AsaBridgeContext ctx) {
        if (moduleId == null || schemaJson == null || ctx == null) return false;
        try {
            JSONObject obj = new JSONObject(schemaJson);
            String title = obj.optString("title", moduleId);
            RegisteredPanel prev = panels.get(moduleId);
            AsaModuleEntry existingEntry = prev != null ? prev.moduleEntry : null;
            panels.put(moduleId, new RegisteredPanel(moduleId, title, obj, existingEntry, ctx));
            return true;
        } catch (Throwable t) {
            ctx.logError("Invalid declarative overlay schema", t);
            return false;
        }
    }

    public static synchronized void registerModuleEntry(
        String moduleId,
        String fallbackName,
        AsaModuleEntry entry,
        AsaBridgeContext ctx
    ) {
        if (moduleId == null || entry == null || ctx == null) return;
        String customTitle = null;
        try {
            customTitle = entry.getMenuTitle();
        } catch (Throwable ignored) {}
        RegisteredPanel prev = panels.get(moduleId);
        String resolvedTitle = (customTitle != null && !customTitle.trim().isEmpty())
            ? customTitle.trim()
            : (prev != null && prev.title != null && !prev.title.trim().isEmpty()
                ? prev.title
                : (fallbackName != null && !fallbackName.trim().isEmpty() ? fallbackName : moduleId));
        JSONObject existingSchema = prev != null ? prev.schema : null;
        panels.put(moduleId, new RegisteredPanel(moduleId, resolvedTitle, existingSchema, entry, ctx));
    }

    public static void dismissMenu() {
        panelExpanded = false;
        List<Runnable> actions;
        synchronized (AsaDeclarativeOverlayHost.class) {
            actions = new ArrayList<>(dismissActions.values());
        }
        for (Runnable r : actions) {
            try {
                r.run();
            } catch (Throwable ignored) {}
        }
    }

    public static synchronized boolean hasRegisteredPanels() {
        return !panels.isEmpty();
    }

    public static void ensureAttached(final Activity activity) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        if (!hasRegisteredPanels() && !AsaRuntimeCoordinator.isSafeModeActive()) return;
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
            snapshot = new ArrayList<>(panels.values());
        }
        if (snapshot.isEmpty() && !AsaRuntimeCoordinator.isSafeModeActive()) return;

        final Runnable attachTask = new Runnable() {
            @Override
            public void run() {
                if (activity.isFinishing() || activity.isDestroyed()) return;
                detachImmediate(activity);

                ViewGroup content = activity.findViewById(android.R.id.content);
                if (!(content instanceof FrameLayout)) return;

                final float d = activity.getResources().getDisplayMetrics().density;
                final DisplayMetrics dm = activity.getResources().getDisplayMetrics();
                final boolean isLandscape = dm.widthPixels > dm.heightPixels;

                final FrameLayout overlayLayer = new FrameLayout(activity);
                overlayLayer.setClickable(false);
                overlayLayer.setFocusable(false);
                overlayLayer.setElevation(dp(d, 16));
                overlayLayer.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT
                ));

                // 1. Official Asa Forge Logo Floating Button (pure AF monogram, zero text clutter)
                final boolean safeMode = AsaRuntimeCoordinator.isSafeModeActive();
                final AsaOfficialMarkView fab = new AsaOfficialMarkView(activity, true, safeMode);
                fab.setContentDescription("AF");
                fab.setElevation(dp(d, 10));
                int fabSize = dp(d, 46);
                final FrameLayout.LayoutParams fabLp = new FrameLayout.LayoutParams(
                    fabSize,
                    fabSize,
                    Gravity.TOP | Gravity.START
                );
                int defaultLeft = Math.max(dp(d, 12), dm.widthPixels - fabSize - dp(d, 14));
                int defaultTop = dp(d, 64);
                AsaModulePreferences hp = hostPrefs;
                if (hp != null && hp.contains("pill_x") && hp.contains("pill_y")) {
                    fabLp.leftMargin = clamp((int) hp.getDouble("pill_x", defaultLeft), dp(d, 8), Math.max(dp(d, 8), dm.widthPixels - fabSize - dp(d, 8)));
                    fabLp.topMargin = clamp((int) hp.getDouble("pill_y", defaultTop), dp(d, 28), Math.max(dp(d, 28), dm.heightPixels - fabSize - dp(d, 28)));
                } else {
                    fabLp.leftMargin = defaultLeft;
                    fabLp.topMargin = defaultTop;
                }
                fab.setLayoutParams(fabLp);

                // 2. Expandable Responsive Floating Menu Container (100% customizable by modder)
                final int maxPanelW = isLandscape
                    ? Math.min(dp(d, 540), (int) (dm.widthPixels * 0.86f))
                    : Math.min(dp(d, 348), (int) (dm.widthPixels * 0.92f));
                final int maxPanelH = isLandscape
                    ? Math.min(dp(d, 340), (int) (dm.heightPixels * 0.88f))
                    : Math.min(dp(d, 500), (int) (dm.heightPixels * 0.80f));

                final LinearLayout panel = new LinearLayout(activity);
                panel.setOrientation(LinearLayout.VERTICAL);
                panel.setBackground(pillBg(BG_OBSIDIAN, STROKE_SUBTLE, dp(d, 18)));
                panel.setPadding(dp(d, 10), dp(d, 9), dp(d, 10), dp(d, 10));
                double savedOpacity = (hp != null) ? hp.getDouble("panel_opacity", 0.96) : 0.96;
                panel.setAlpha((float) Math.max(0.70, Math.min(1.0, savedOpacity)));
                final FrameLayout.LayoutParams panelLp = new FrameLayout.LayoutParams(
                    maxPanelW,
                    maxPanelH,
                    Gravity.CENTER
                );
                panel.setLayoutParams(panelLp);
                panel.setVisibility(panelExpanded ? View.VISIBLE : View.GONE);
                fab.setVisibility(panelExpanded ? View.GONE : View.VISIBLE);

                final Runnable dismissLocal = new Runnable() {
                    @Override
                    public void run() {
                        activity.runOnUiThread(new Runnable() {
                            @Override
                            public void run() {
                                panelExpanded = false;
                                panel.setVisibility(View.GONE);
                                fab.setVisibility(View.VISIBLE);
                            }
                        });
                    }
                };
                synchronized (AsaDeclarativeOverlayHost.class) {
                    dismissActions.put(activity, dismissLocal);
                }

                // Minimal Branded Header Bar: Official AF mini-mark + active title + Info + Minimize
                final LinearLayout header = new LinearLayout(activity);
                header.setOrientation(LinearLayout.HORIZONTAL);
                header.setGravity(Gravity.CENTER_VERTICAL);
                header.setPadding(dp(d, 2), 0, dp(d, 2), dp(d, 6));

                AsaOfficialMarkView miniMark = new AsaOfficialMarkView(activity, false, safeMode);
                LinearLayout.LayoutParams markLp = new LinearLayout.LayoutParams(dp(d, 26), dp(d, 17));
                markLp.rightMargin = dp(d, 8);
                miniMark.setLayoutParams(markLp);
                header.addView(miniMark);

                final TextView headerTitle = new TextView(activity);
                headerTitle.setText(snapshot.isEmpty() ? "Asa Forge" : snapshot.get(0).title);
                headerTitle.setTextSize(12f);
                headerTitle.setTypeface(null, Typeface.BOLD);
                headerTitle.setTextColor(TEXT_PRIMARY);
                headerTitle.setSingleLine(true);
                headerTitle.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                header.addView(headerTitle);

                final TextView infoToggleBtn = new TextView(activity);
                infoToggleBtn.setText("AF");
                infoToggleBtn.setTextSize(10.5f);
                infoToggleBtn.setTypeface(null, Typeface.BOLD);
                infoToggleBtn.setTextColor(TEXT_SECONDARY);
                infoToggleBtn.setPadding(dp(d, 9), dp(d, 4), dp(d, 9), dp(d, 4));
                infoToggleBtn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 9)));
                LinearLayout.LayoutParams infoLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                );
                infoLp.rightMargin = dp(d, 6);
                infoToggleBtn.setLayoutParams(infoLp);
                header.addView(infoToggleBtn);

                TextView minBtn = new TextView(activity);
                minBtn.setText("✕");
                minBtn.setTextSize(11.5f);
                minBtn.setTypeface(null, Typeface.BOLD);
                minBtn.setTextColor(TEXT_PRIMARY);
                minBtn.setPadding(dp(d, 9), dp(d, 3), dp(d, 9), dp(d, 3));
                minBtn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 9)));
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

                // Declarative feedback line (shown only for Declarative JSON & AF Info tabs; hidden when modder provides custom View)
                final TextView statusLine = new TextView(activity);
                statusLine.setText(safeMode
                    ? "SAFE MODE ACTIVE — Check AF tab to recover"
                    : "Ready");
                statusLine.setTextSize(10.5f);
                statusLine.setTextColor(safeMode ? AMBER_WARN : TEXT_SECONDARY);
                statusLine.setPadding(dp(d, 8), dp(d, 5), dp(d, 8), dp(d, 5));
                statusLine.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 8)));
                LinearLayout.LayoutParams stLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
                );
                stLp.bottomMargin = dp(d, 7);
                statusLine.setLayoutParams(stLp);
                panel.addView(statusLine);

                // Module Switcher Bar (shown cleanly ONLY when >1 module is registered)
                final LinearLayout tabContainer = new LinearLayout(activity);
                tabContainer.setOrientation(LinearLayout.HORIZONTAL);
                LinearLayout.LayoutParams trLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                );
                trLp.bottomMargin = dp(d, 7);
                tabContainer.setLayoutParams(trLp);
                tabContainer.setVisibility(snapshot.size() > 1 ? View.VISIBLE : View.GONE);
                panel.addView(tabContainer);

                // Flexible Content Host: hosts either modder's 100% custom View OR scrollable Declarative/Info content
                final FrameLayout contentHost = new FrameLayout(activity);
                contentHost.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
                ));
                panel.addView(contentHost);

                final int totalTabs = snapshot.size() + 1;
                final int sysTabIdx = snapshot.size();
                if (selectedTabIdx >= totalTabs) selectedTabIdx = 0;

                final Runnable[] renderTabRef = new Runnable[1];
                renderTabRef[0] = new Runnable() {
                    @Override
                    public void run() {
                        if (selectedTabIdx >= totalTabs) selectedTabIdx = 0;
                        boolean viewingSys = (selectedTabIdx == sysTabIdx);
                        infoToggleBtn.setTextColor(viewingSys ? TEXT_PRIMARY : TEXT_SECONDARY);
                        infoToggleBtn.setBackground(pillBg(
                            viewingSys ? VIOLET_PRIMARY : SURFACE_ELEVATED,
                            viewingSys ? VIOLET_PRIMARY : STROKE_SUBTLE,
                            dp(d, 9)
                        ));

                        if (snapshot.size() > 1) {
                            tabContainer.setVisibility(View.VISIBLE);
                            tabContainer.removeAllViews();
                            for (int i = 0; i < snapshot.size(); i++) {
                                final int idx = i;
                                TextView tab = new TextView(activity);
                                tab.setText(snapshot.get(i).title);
                                tab.setTextSize(10.5f);
                                tab.setTypeface(null, Typeface.BOLD);
                                tab.setGravity(Gravity.CENTER);
                                tab.setSingleLine(true);
                                boolean sel = (i == selectedTabIdx);
                                tab.setTextColor(sel ? TEXT_PRIMARY : TEXT_SECONDARY);
                                tab.setPadding(dp(d, 7), dp(d, 5), dp(d, 7), dp(d, 5));
                                tab.setBackground(pillBg(
                                    sel ? VIOLET_PRIMARY : SURFACE_CARD,
                                    sel ? VIOLET_PRIMARY : STROKE_SUBTLE,
                                    dp(d, 9)
                                ));
                                LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                                if (i < snapshot.size() - 1) tlp.rightMargin = dp(d, 5);
                                tab.setLayoutParams(tlp);
                                tab.setOnClickListener(new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        selectedTabIdx = idx;
                                        renderTabRef[0].run();
                                    }
                                });
                                tabContainer.addView(tab);
                            }
                        } else {
                            tabContainer.setVisibility(View.GONE);
                        }

                        contentHost.removeAllViews();
                        if (viewingSys || snapshot.isEmpty()) {
                            headerTitle.setText("Asa Forge • Runtime");
                            statusLine.setVisibility(safeMode ? View.VISIBLE : View.GONE);
                            ScrollView sv = new ScrollView(activity);
                            sv.setLayoutParams(new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
                            ));
                            LinearLayout bodyCol = new LinearLayout(activity);
                            bodyCol.setOrientation(LinearLayout.VERTICAL);
                            sv.addView(bodyCol);
                            renderSystemDiagnosticsTab(activity, bodyCol, panel, statusLine, d);
                            contentHost.addView(sv);
                            return;
                        }

                        RegisteredPanel rp = snapshot.get(selectedTabIdx);
                        headerTitle.setText(rp.title);

                        // 1. Modder Custom View (100% customizable menu content!)
                        View customView = null;
                        if (rp.moduleEntry != null) {
                            try {
                                customView = rp.moduleEntry.onCreateMenuView(activity, rp.context);
                            } catch (Throwable t) {
                                rp.context.logError("onCreateMenuView failed for " + rp.moduleId, t);
                                TextView errTv = new TextView(activity);
                                errTv.setText("Menu modul gagal dimuat: " + t.getClass().getSimpleName());
                                errTv.setTextColor(ROSE_ERR);
                                errTv.setTextSize(11.5f);
                                errTv.setPadding(dp(d, 8), dp(d, 8), dp(d, 8), dp(d, 8));
                                customView = errTv;
                            }
                        }

                        if (customView != null) {
                            statusLine.setVisibility(View.GONE);
                            if (customView.getParent() instanceof ViewGroup) {
                                ((ViewGroup) customView.getParent()).removeView(customView);
                            }
                            if (customView.getLayoutParams() == null) {
                                customView.setLayoutParams(new FrameLayout.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
                                ));
                            }
                            contentHost.addView(customView);
                            return;
                        }

                        // 2. Declarative JSON Schema Panel (v2/v3 backward compatibility)
                        if (rp.schema != null) {
                            statusLine.setVisibility(View.VISIBLE);
                            ScrollView sv = new ScrollView(activity);
                            sv.setLayoutParams(new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
                            ));
                            LinearLayout bodyCol = new LinearLayout(activity);
                            bodyCol.setOrientation(LinearLayout.VERTICAL);
                            sv.addView(bodyCol);
                            renderSchemaControls(activity, rp, bodyCol, statusLine, d, renderTabRef[0]);
                            contentHost.addView(sv);
                            return;
                        }

                        // 3. Headless / background module fallback card
                        statusLine.setVisibility(View.GONE);
                        ScrollView sv = new ScrollView(activity);
                        sv.setLayoutParams(new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT
                        ));
                        LinearLayout bodyCol = new LinearLayout(activity);
                        bodyCol.setOrientation(LinearLayout.VERTICAL);
                        sv.addView(bodyCol);
                        LinearLayout card = makeSecCard(activity, d);
                        TextView tv = new TextView(activity);
                        String summary = "";
                        try {
                            summary = rp.moduleEntry != null ? rp.moduleEntry.getDiagnosticSummary() : "active";
                        } catch (Throwable ignored) {}
                        tv.setText(rp.title + "\n" + rp.moduleId + " v" + rp.context.getModuleVersion() + "\nStatus: " + summary);
                        tv.setTextSize(11.5f);
                        tv.setTextColor(TEXT_PRIMARY);
                        card.addView(tv);
                        bodyCol.addView(card);
                        contentHost.addView(sv);
                    }
                };

                infoToggleBtn.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        if (selectedTabIdx == sysTabIdx && !snapshot.isEmpty()) {
                            selectedTabIdx = 0;
                        } else {
                            selectedTabIdx = sysTabIdx;
                        }
                        renderTabRef[0].run();
                    }
                });

                renderTabRef[0].run();

                // Draggable touch handler on floating pill with Magnetic Left/Right Edge Snap & saved coordinates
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
                                    int maxX = Math.max(dp(d, 8), overlayLayer.getWidth() - v.getWidth() - dp(d, 8));
                                    int maxY = Math.max(dp(d, 16), overlayLayer.getHeight() - v.getHeight() - dp(d, 16));
                                    fabLp.leftMargin = clamp((int) (origLeft + dx), dp(d, 8), maxX);
                                    fabLp.topMargin = clamp((int) (origTop + dy), dp(d, 16), maxY);
                                    v.setLayoutParams(fabLp);
                                }
                                return true;
                            case MotionEvent.ACTION_UP:
                                if (!dragged) {
                                    panelExpanded = true;
                                    fab.setVisibility(View.GONE);
                                    panel.setVisibility(View.VISIBLE);
                                    renderTabRef[0].run();
                                } else {
                                    // Magnetic edge snap to nearest left or right viewport margin
                                    int maxX = Math.max(dp(d, 8), overlayLayer.getWidth() - v.getWidth() - dp(d, 8));
                                    int center = fabLp.leftMargin + v.getWidth() / 2;
                                    fabLp.leftMargin = (center < overlayLayer.getWidth() / 2) ? dp(d, 10) : maxX;
                                    v.setLayoutParams(fabLp);
                                    AsaModulePreferences p = hostPrefs;
                                    if (p != null) {
                                        p.putDouble("pill_x", fabLp.leftMargin);
                                        p.putDouble("pill_y", fabLp.topMargin);
                                    }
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
            dismissActions.remove(activity);
        }
        if (existing != null && existing.getParent() instanceof ViewGroup) {
            ((ViewGroup) existing.getParent()).removeView(existing);
        }
    }

    private static void renderSystemDiagnosticsTab(
        Activity activity,
        LinearLayout body,
        final LinearLayout panel,
        final TextView statusLine,
        float d
    ) {
        // Opacity Control Card
        LinearLayout opCard = makeSecCard(activity, d);
        final AsaModulePreferences hp = hostPrefs;
        double curOpacity = (hp != null) ? hp.getDouble("panel_opacity", 0.96) : 0.96;
        final TextView opLbl = new TextView(activity);
        opLbl.setText(String.format(Locale.US, "Panel Opacity: %d%%", (int) Math.round(curOpacity * 100)));
        opLbl.setTextSize(11.5f);
        opLbl.setTypeface(null, Typeface.BOLD);
        opLbl.setTextColor(LILAC_SOFT);
        opCard.addView(opLbl);

        SeekBar opBar = new SeekBar(activity);
        opBar.setMax(30); // 70%..100%
        opBar.setProgress(clamp((int) Math.round((curOpacity - 0.70) * 100), 0, 30));
        opBar.setProgressTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        opBar.setThumbTintList(ColorStateList.valueOf(LILAC_SOFT));
        opBar.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override
            public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
                double val = 0.70 + (progress / 100.0);
                panel.setAlpha((float) val);
                opLbl.setText(String.format(Locale.US, "Panel Opacity: %d%%", 70 + progress));
            }
            @Override public void onStartTrackingTouch(SeekBar seekBar) {}
            @Override
            public void onStopTrackingTouch(SeekBar seekBar) {
                if (hp != null) hp.putDouble("panel_opacity", 0.70 + (seekBar.getProgress() / 100.0));
            }
        });
        opCard.addView(opBar);
        body.addView(opCard);

        // Koneksi Bridge & Konfigurasi Diagnostik (Offline Local IPC)
        LinearLayout connCard = makeSecCard(activity, d);
        TextView connTitle = new TextView(activity);
        connTitle.setText("Sistem Diagnostik & Koneksi (Offline)");
        connTitle.setTextSize(11.5f);
        connTitle.setTypeface(null, Typeface.BOLD);
        connTitle.setTextColor(LILAC_SOFT);
        connCard.addView(connTitle);

        TextView connBody = new TextView(activity);
        String nativeState = AsaRuntimeCoordinator.isNativeBridgeConnected() ? "Terhubung (libasa_bridge_native.so)" : "Tidak dimuat";
        String facName = AsaRuntimeCoordinator.getDelegateFactoryName();
        String facLabel = (facName != null && !facName.isEmpty()) ? facName : "(default Android factory)";
        connBody.setText(
            "• JVM Bridge: Aktif (" + AsaRuntimeCoordinator.getDelegateResolutionSource() + ")\n" +
            "• Native Bridge: " + nativeState + "\n" +
            "• Delegate Factory: " + facLabel + "\n" +
            "• Lifecycle Events: " + AsaRuntimeCoordinator.getActivityLifecycleEvents() +
            " • Boot Window: " + AsaRuntimeCoordinator.getHealthyBootDelayMs() + "ms\n" +
            "• Launcher: " + AsaRuntimeCoordinator.getConfiguredLauncherPackage() + " (Offline Only)"
        );
        connBody.setTextSize(10f);
        connBody.setTextColor(TEXT_PRIMARY);
        connBody.setPadding(0, dp(d, 4), 0, 0);
        connCard.addView(connBody);
        body.addView(connCard);

        // Pemeriksaan Integritas File via SHA-256 Hash
        LinearLayout integCard = makeSecCard(activity, d);
        TextView integTitle = new TextView(activity);
        integTitle.setText("Integritas File & Hash (SHA-256)");
        integTitle.setTextSize(11.5f);
        integTitle.setTypeface(null, Typeface.BOLD);
        integTitle.setTextColor(LILAC_SOFT);
        integCard.addView(integTitle);

        final TextView integStatus = new TextView(activity);
        integStatus.setTextSize(10.5f);
        integStatus.setPadding(0, dp(d, 4), 0, dp(d, 6));
        com.asaforge.bridge.runtime.PayloadIntegrityVerifier.IntegrityCheckResult initInteg =
            AsaRuntimeCoordinator.getLastIntegrityResult();
        if (initInteg == null) {
            integStatus.setText("Status: Belum diverifikasi");
            integStatus.setTextColor(TEXT_SECONDARY);
        } else {
            integStatus.setText("Status: " + initInteg.status + " — " + initInteg.summary);
            integStatus.setTextColor(initInteg.isOk() ? EMERALD_OK : ("NO_MANIFEST".equals(initInteg.status) ? AMBER_WARN : ROSE_ERR));
        }
        integCard.addView(integStatus);

        TextView reverifyBtn = new TextView(activity);
        reverifyBtn.setText("Verifikasi Ulang Hash SHA-256");
        reverifyBtn.setTextSize(10.5f);
        reverifyBtn.setTypeface(null, Typeface.BOLD);
        reverifyBtn.setTextColor(TEXT_PRIMARY);
        reverifyBtn.setGravity(Gravity.CENTER);
        reverifyBtn.setPadding(dp(d, 10), dp(d, 6), dp(d, 10), dp(d, 6));
        reverifyBtn.setBackground(pillBg(SURFACE_ELEVATED, VIOLET_PRIMARY, dp(d, 8)));
        reverifyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                com.asaforge.bridge.runtime.PayloadIntegrityVerifier.IntegrityCheckResult res =
                    AsaRuntimeCoordinator.verifyPayloadIntegrityNow();
                integStatus.setText("Status: " + res.status + " — " + res.summary);
                integStatus.setTextColor(res.isOk() ? EMERALD_OK : ("NO_MANIFEST".equals(res.status) ? AMBER_WARN : ROSE_ERR));
                statusLine.setTextColor(res.isOk() ? EMERALD_OK : AMBER_WARN);
                statusLine.setText("Integritas Hash: " + res.status + " (" + res.summary + ")");
            }
        });
        integCard.addView(reverifyBtn);
        body.addView(integCard);

        // Runtime & Safe-Mode Telemetry Card
        LinearLayout diagCard = makeSecCard(activity, d);
        TextView hdr = new TextView(activity);
        hdr.setText("Runtime Telemetry (" + AsaRuntimeCoordinator.getDelegateResolutionSource() + ")");
        hdr.setTextSize(11.5f);
        hdr.setTypeface(null, Typeface.BOLD);
        hdr.setTextColor(LILAC_SOFT);
        diagCard.addView(hdr);

        for (AsaRuntimeCoordinator.ModuleTelemetry t : AsaRuntimeCoordinator.getTelemetrySnapshot()) {
            TextView row = new TextView(activity);
            row.setText("• " + t.name + " v" + t.version + " [api=v" + t.negotiatedApiVersion + ", " + t.state + "]\n  " + t.summary);
            row.setTextSize(10.5f);
            row.setTextColor("ACTIVE".equals(t.state) ? EMERALD_OK : ("QUARANTINED_SAFE_MODE".equals(t.state) ? AMBER_WARN : ROSE_ERR));
            row.setPadding(0, dp(d, 4), 0, dp(d, 2));
            diagCard.addView(row);
        }

        java.util.List<com.asaforge.bridge.runtime.SafeModeGuard.ModuleSafeState> quarantinedStates =
            AsaRuntimeCoordinator.listQuarantinedStates();
        if (!quarantinedStates.isEmpty()) {
            LinearLayout smCard = makeSecCard(activity, d);
            TextView smTitle = new TextView(activity);
            smTitle.setText("Safe Mode Recovery (" + quarantinedStates.size() + " Quarantined)");
            smTitle.setTextSize(11.5f);
            smTitle.setTypeface(null, Typeface.BOLD);
            smTitle.setTextColor(AMBER_WARN);
            smCard.addView(smTitle);

            TextView smNote = new TextView(activity);
            smNote.setText("Faulty modules were isolated automatically. App data & saved module settings are preserved.");
            smNote.setTextSize(10f);
            smNote.setTextColor(TEXT_SECONDARY);
            smNote.setPadding(0, dp(d, 2), 0, dp(d, 6));
            smCard.addView(smNote);

            for (final com.asaforge.bridge.runtime.SafeModeGuard.ModuleSafeState q : quarantinedStates) {
                LinearLayout qRow = new LinearLayout(activity);
                qRow.setOrientation(LinearLayout.HORIZONTAL);
                qRow.setGravity(Gravity.CENTER_VERTICAL);
                qRow.setPadding(0, dp(d, 4), 0, dp(d, 4));

                TextView qInfo = new TextView(activity);
                String errLine = (q.lastError != null && !q.lastError.isEmpty()) ? ("\n  Fault: " + q.lastError) : "";
                qInfo.setText("• " + q.moduleId + " (" + q.uncleanBootCount + " unclean boots)" + errLine);
                qInfo.setTextSize(10f);
                qInfo.setTextColor(TEXT_PRIMARY);
                qInfo.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                qRow.addView(qInfo);

                final TextView reenableOne = new TextView(activity);
                reenableOne.setText("Re-enable");
                reenableOne.setTextSize(10f);
                reenableOne.setTypeface(null, Typeface.BOLD);
                reenableOne.setTextColor(TEXT_PRIMARY);
                reenableOne.setPadding(dp(d, 8), dp(d, 5), dp(d, 8), dp(d, 5));
                reenableOne.setBackground(pillBg(VIOLET_PRIMARY, VIOLET_PRIMARY, dp(d, 8)));
                reenableOne.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        AsaRuntimeCoordinator.reenableQuarantinedModule(q.moduleId);
                        reenableOne.setText("Queued");
                        reenableOne.setBackground(pillBg(EMERALD_OK, EMERALD_OK, dp(d, 8)));
                        statusLine.setTextColor(EMERALD_OK);
                        statusLine.setText("Re-enabled " + q.moduleId + " — restart app to reload (prefs preserved).");
                    }
                });
                qRow.addView(reenableOne);
                smCard.addView(qRow);
            }

            TextView resetBtn = new TextView(activity);
            resetBtn.setText("Re-enable All Quarantined Modules");
            resetBtn.setTextSize(11f);
            resetBtn.setTypeface(null, Typeface.BOLD);
            resetBtn.setTextColor(TEXT_PRIMARY);
            resetBtn.setGravity(Gravity.CENTER);
            resetBtn.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
            resetBtn.setBackground(pillBg(AMBER_WARN, AMBER_WARN, dp(d, 8)));
            LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            rlp.topMargin = dp(d, 6);
            resetBtn.setLayoutParams(rlp);
            resetBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AsaRuntimeCoordinator.resetSafeMode();
                    statusLine.setTextColor(EMERALD_OK);
                    statusLine.setText("All Safe Mode quarantines cleared — restart app to reload modules.");
                }
            });
            smCard.addView(resetBtn);
            body.addView(smCard);
        }
        body.addView(diagCard);

        // Command History Card
        LinearLayout histCard = makeSecCard(activity, d);
        TextView hTitle = new TextView(activity);
        hTitle.setText("Recent Commands (" + commandHistory.size() + ")");
        hTitle.setTextSize(11.5f);
        hTitle.setTypeface(null, Typeface.BOLD);
        hTitle.setTextColor(LILAC_SOFT);
        histCard.addView(hTitle);

        synchronized (commandHistory) {
            if (commandHistory.isEmpty()) {
                TextView empty = new TextView(activity);
                empty.setText("(no commands dispatched yet)");
                empty.setTextSize(10.5f);
                empty.setTextColor(TEXT_SECONDARY);
                histCard.addView(empty);
            } else {
                for (String entry : commandHistory) {
                    TextView row = new TextView(activity);
                    row.setText(entry);
                    row.setTextSize(10f);
                    row.setTypeface(Typeface.MONOSPACE);
                    row.setTextColor(TEXT_PRIMARY);
                    row.setPadding(0, dp(d, 2), 0, dp(d, 2));
                    histCard.addView(row);
                }
            }
        }
        body.addView(histCard);
    }

    private static LinearLayout makeSecCard(Activity activity, float d) {
        LinearLayout secCard = new LinearLayout(activity);
        secCard.setOrientation(LinearLayout.VERTICAL);
        secCard.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 12)));
        secCard.setPadding(dp(d, 10), dp(d, 8), dp(d, 10), dp(d, 8));
        LinearLayout.LayoutParams scLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        scLp.bottomMargin = dp(d, 8);
        secCard.setLayoutParams(scLp);
        return secCard;
    }

    private static void renderSchemaControls(
        final Activity activity,
        final RegisteredPanel rp,
        LinearLayout body,
        final TextView statusLine,
        final float d,
        final Runnable rerenderTab
    ) {
        JSONArray sections = rp.schema.optJSONArray("sections");
        if (sections == null) return;

        for (int s = 0; s < sections.length(); s++) {
            JSONObject sec = sections.optJSONObject(s);
            if (sec == null) continue;
            final String secTitle = sec.optString("title", "Section");
            final boolean initialCollapsed = sec.optBoolean("collapsed", false);

            LinearLayout secCard = makeSecCard(activity, d);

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

        // Per-module Reset Defaults action (clears AsaModulePreferences and re-renders)
        if (rp.context.getPreferences() != null) {
            TextView resetPrefs = new TextView(activity);
            resetPrefs.setText("Reset Saved Defaults");
            resetPrefs.setTextSize(11f);
            resetPrefs.setTypeface(null, Typeface.BOLD);
            resetPrefs.setTextColor(TEXT_SECONDARY);
            resetPrefs.setGravity(Gravity.CENTER);
            resetPrefs.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
            resetPrefs.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
            resetPrefs.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    AsaModulePreferences prefs = rp.context.getPreferences();
                    if (prefs != null) prefs.clear();
                    statusLine.setTextColor(EMERALD_OK);
                    statusLine.setText("Saved preferences reset for " + rp.title);
                    rerenderTab.run();
                }
            });
            body.addView(resetPrefs);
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
        final String prefKey = "ctrl_" + id;
        final AsaModulePreferences prefs = ctx.getPreferences();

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

            boolean initial = ctrl.optBoolean("default", false);
            if (prefs != null && prefs.contains(prefKey)) {
                initial = prefs.getBoolean(prefKey, initial);
            }

            Switch sw = new Switch(activity);
            sw.setChecked(initial);
            sw.setThumbTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
            sw.setTrackTintList(ColorStateList.valueOf(SURFACE_ELEVATED));
            sw.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(android.widget.CompoundButton buttonView, boolean isChecked) {
                    if (prefs != null) prefs.putBoolean(prefKey, isChecked);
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
            double initial = ctrl.optDouble("default", minVal);
            if (prefs != null && prefs.contains(prefKey)) {
                initial = Math.max(minVal, Math.min(maxVal, prefs.getDouble(prefKey, initial)));
            }
            final int stepsCount = Math.max(1, (int) Math.round((maxVal - minVal) / step));

            final TextView lbl = new TextView(activity);
            lbl.setText(String.format(Locale.US, "%s: %.2f", label, initial));
            lbl.setTextSize(11.5f);
            lbl.setTextColor(TEXT_PRIMARY);
            lbl.setPadding(0, dp(d, 4), 0, dp(d, 2));

            SeekBar sb = new SeekBar(activity);
            sb.setMax(stepsCount);
            sb.setProgress(clamp((int) Math.round((initial - minVal) / step), 0, stepsCount));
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
                    if (prefs != null) prefs.putDouble(prefKey, v);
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

            String initialTxt = ctrl.optString("default", "");
            if (prefs != null && prefs.contains(prefKey)) {
                initialTxt = prefs.getString(prefKey, initialTxt);
            }

            final EditText et = new EditText(activity);
            et.setHint(label);
            et.setHintTextColor(TEXT_SECONDARY);
            et.setText(initialTxt);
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
                    if (prefs != null) prefs.putString(prefKey, txt);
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
            slp.bottomMargin = dp(d, 6);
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

    private static void recordHistory(String line) {
        synchronized (commandHistory) {
            commandHistory.addFirst(line);
            while (commandHistory.size() > MAX_CMD_HISTORY) {
                commandHistory.removeLast();
            }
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
            statusLine.setTextColor(EMERALD_OK);
            statusLine.setText("Saved locally to preferences");
            recordHistory("LOCAL_PREF_SAVED " + payloadJson);
            return;
        }
        long reqId = ctx.dispatchHostCommand(command, payloadJson, new AsaCommandCallback() {
            @Override
            public void onCommandResult(final long requestId, final int statusCode, final String resultJson) {
                final String preview = (resultJson != null && resultJson.length() > 64)
                    ? resultJson.substring(0, 64) + "..." : resultJson;
                final String msg = command + " [" + (statusCode == 0 ? "OK" : "ERR " + statusCode) + "] " + preview;
                recordHistory(msg);
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        statusLine.setTextColor(statusCode == 0 ? EMERALD_OK : ROSE_ERR);
                        statusLine.setText(msg);
                    }
                });
            }
        });
        if (reqId < 0) {
            String err = "Host command unavailable (code=" + reqId + ")";
            recordHistory(command + " -> " + err);
            statusLine.setTextColor(ROSE_ERR);
            statusLine.setText(err);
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
