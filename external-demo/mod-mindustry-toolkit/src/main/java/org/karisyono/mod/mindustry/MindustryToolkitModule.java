/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package org.karisyono.mod.mindustry;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.DisplayMetrics;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.Switch;
import android.widget.TextView;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;
import com.asaforge.bridge.sdk.AsaModulePreferences;

import java.lang.ref.WeakReference;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Independent Asa Forge AFMOD v2 for Mindustry (GPL-3.0 open-source factory & tower-defense game).
 *
 * Strictly singleplayer/local-only (automatically suspends all Autoplay & local rule helpers when
 * connected to a multiplayer server via Vars.net.client()).
 *
 * Features:
 * - Activity-scoped draggable floating pill (AF • MND / AF • AUTO) with magnetic edge snap.
 * - Tab 1 (Autoplay): Multi-mode real-time Autopilot hooked on EventType.Trigger.beforeGameUpdate:
 *     0 = Smart Auto (Combat -> Build/Rebuild -> Repair -> Mine & Deposit)
 *     1 = Auto Mine (MinerAI with Serpulo floor-ore & Erekir wall-ore scarcest-item fallback)
 *     2 = Auto Build (BuilderAI for queued plans & automatic destroyed-block rebuild)
 *     3 = Auto Repair (RepairAI for damaged friendly buildings)
 *     4 = Auto Combat (FlyingAI enemy hunter & kiter)
 *     + Auto-Base Builder (native BaseBuilderAI colony builder)
 *     + Auto-RTS Army Commander (native RtsAI squad controller)
 *     + Auto-Follow Camera & Auto-Heal Ship/Core.
 * - Tab 2 (Items): Dynamic Serpulo/Erekir Core Item Spawner (reads live Vars.content.items()).
 * - Tab 3 (Unit & Rules): Full Heal + Shield, Repair All Buildings, Skip Wave, Sandbox/Infinite
 *   Resources, Instant Build, Unlimited Unit Cap, and Fast Build/Mine/Damage (3x).
 * - Tab 4 (Speed & Info): Native Game Speed (0.50x - 4.00x via Time.setDeltaProvider),
 *   Disable Fog & Darkness, Extended Camera Zoom, and Runtime Diagnostics.
 */
public final class MindustryToolkitModule implements AsaModuleEntry {
    private static final String OVERLAY_TAG = "asaforge_mindustry_toolkit_overlay";

    private static final int BG_OBSIDIAN = Color.parseColor("#EC080612");
    private static final int SURFACE_CARD = Color.parseColor("#161227");
    private static final int SURFACE_ELEVATED = Color.parseColor("#211A3A");
    private static final int STROKE_SUBTLE = Color.parseColor("#352A59");
    private static final int VIOLET_PRIMARY = Color.parseColor("#8D38FC");
    private static final int LILAC_SOFT = Color.parseColor("#DDBCFC");
    private static final int TEXT_PRIMARY = Color.parseColor("#F5E9FF");
    private static final int TEXT_SECONDARY = Color.parseColor("#A79BC2");
    private static final int EMERALD_OK = Color.parseColor("#10B981");
    private static final int EMERALD_BG = Color.parseColor("#E60B3B2B");
    private static final int AMBER_WARN = Color.parseColor("#F59E0B");
    private static final int ROSE_ERR = Color.parseColor("#F43F5E");

    private static final int MODE_SMART = 0;
    private static final int MODE_MINE = 1;
    private static final int MODE_BUILD = 2;
    private static final int MODE_REPAIR = 3;
    private static final int MODE_COMBAT = 4;

    private static final String[] MODE_LABELS = new String[]{
        "Smart Auto", "Auto Mine", "Auto Build", "Auto Repair", "Auto Combat"
    };

    private volatile AsaBridgeContext bridgeCtx;
    private volatile WeakReference<Activity> activeActivityRef = new WeakReference<>(null);
    private volatile WeakReference<TextView> pillRef = new WeakReference<>(null);
    private volatile WeakReference<TextView> telemetryRef = new WeakReference<>(null);

    private volatile boolean expanded = false;
    private volatile int activeTab = 0; // 0=Autoplay, 1=Items, 2=Unit/Rules, 3=Speed/Info

    // Autoplay state (updated from UI, read on game render thread)
    private volatile boolean autoPlayEnabled = false;
    private volatile int autoPlayMode = MODE_SMART;
    private volatile boolean autoBaseBuilder = false;
    private volatile boolean autoRtsCommander = false;
    private volatile boolean autoFollowCamera = true;
    private volatile boolean autoHealEnabled = false;
    private volatile float desiredGameSpeed = 1.0f;

    // Runtime diagnostics & telemetry
    private final AtomicBoolean updateHookInstalled = new AtomicBoolean(false);
    private final AtomicInteger dispatchedOps = new AtomicInteger(0);
    private final AtomicLong autoPlayTicks = new AtomicLong(0);
    private volatile String lastAutoAction = "Standby";
    private volatile String lastTelemetryText = "Waiting for active singleplayer match...";
    private volatile boolean multiplayerBlocked = false;

    // Game-thread cached AI instances (accessed only on Arc render/update thread)
    private Object cachedMinerAi;
    private Object cachedBuilderAi;
    private Object cachedRepairAi;
    private Object cachedFlyingAi;
    private Object cachedBaseBuilderAi;
    private Object cachedBaseBuilderTeamData;
    private Object cachedRtsAi;
    private Object cachedRtsTeamData;
    private Object originalDeltaProvider;
    private float appliedSpeedMultiplier = 1.0f;
    private int telemetryFrameDivider = 0;

    // UI refresh loop while panel is visible
    private final Handler uiHandler = new Handler(Looper.getMainLooper());
    private final Runnable uiTelemetryRefresher = new Runnable() {
        @Override
        public void run() {
            TextView tv = telemetryRef.get();
            if (expanded && tv != null && tv.isAttachedToWindow()) {
                tv.setText(lastTelemetryText);
                uiHandler.postDelayed(this, 650L);
            }
        }
    };

    @Override
    public void onModuleInit(AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        loadPersistedPrefs(ctx);
        ctx.logInfo("MindustryToolkitModule initialized (api=v" + ctx.getAsaApiVersion() + ", pkg=" + ctx.getTargetPackageName() + ")");
    }

    @Override
    public void onActivityCreated(final Activity activity, final AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        this.activeActivityRef = new WeakReference<>(activity);
        loadPersistedPrefs(ctx);
        attachOverlayPost(activity, ctx);
        scheduleHookInstall(activity);
    }

    @Override
    public void onActivityResumed(final Activity activity, final AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        this.activeActivityRef = new WeakReference<>(activity);
        attachOverlayPost(activity, ctx);
        scheduleHookInstall(activity);
    }

    @Override
    public void onActivityDestroyed(final Activity activity) {
        uiHandler.removeCallbacks(uiTelemetryRefresher);
        Activity cur = activeActivityRef.get();
        if (cur == activity) {
            activeActivityRef = new WeakReference<>(null);
            pillRef = new WeakReference<>(null);
            telemetryRef = new WeakReference<>(null);
        }
        try {
            if (activity != null) {
                ViewGroup root = activity.findViewById(android.R.id.content);
                if (root != null) {
                    View existing = root.findViewWithTag(OVERLAY_TAG);
                    if (existing != null) root.removeView(existing);
                }
            }
        } catch (Throwable ignored) {}
    }

    @Override
    public String getDiagnosticSummary() {
        return "Mindustry Toolkit & Autoplay | auto=" + autoPlayEnabled
            + " | mode=" + MODE_LABELS[clamp(autoPlayMode, 0, MODE_LABELS.length - 1)]
            + " | ticks=" + autoPlayTicks.get()
            + " | ops=" + dispatchedOps.get();
    }

    private void loadPersistedPrefs(AsaBridgeContext ctx) {
        try {
            AsaModulePreferences prefs = ctx != null ? ctx.getPreferences() : null;
            if (prefs == null) return;
            autoPlayMode = clamp((int) prefs.getDouble("autoplay_mode", MODE_SMART), 0, MODE_LABELS.length - 1);
            autoFollowCamera = prefs.getBoolean("autoplay_follow_cam", true);
            autoHealEnabled = prefs.getBoolean("autoplay_heal", false);
            desiredGameSpeed = (float) clampDouble(prefs.getDouble("game_speed", 1.0), 0.5, 4.0);
        } catch (Throwable ignored) {}
    }

    // ==================== OVERLAY ATTACHMENT & UI ====================

    private void attachOverlayPost(final Activity activity, final AsaBridgeContext ctx) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
        View decor = activity.getWindow() != null ? activity.getWindow().getDecorView() : null;
        if (decor == null) return;
        decor.post(new Runnable() {
            @Override
            public void run() {
                attachOverlayNow(activity, ctx);
            }
        });
    }

    private void attachOverlayNow(final Activity activity, final AsaBridgeContext ctx) {
        try {
            if (activity.isFinishing() || activity.isDestroyed()) return;
            ViewGroup root = activity.findViewById(android.R.id.content);
            if (root == null) return;
            View existing = root.findViewWithTag(OVERLAY_TAG);
            if (existing != null) {
                existing.bringToFront();
                updatePillBadge();
                return;
            }

            final DisplayMetrics dm = activity.getResources().getDisplayMetrics();
            final float d = dm.density;
            final AsaModulePreferences prefs = ctx.getPreferences();

            final FrameLayout container = new FrameLayout(activity);
            container.setTag(OVERLAY_TAG);
            container.setLayoutParams(new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            ));

            // 1. Draggable Floating Pill (AF • MND / AF • AUTO)
            final TextView pill = new TextView(activity);
            pill.setTextSize(11.5f);
            pill.setTypeface(null, Typeface.BOLD);
            pill.setTextColor(TEXT_PRIMARY);
            pill.setGravity(Gravity.CENTER);
            pill.setPadding(dp(d, 13), dp(d, 8), dp(d, 13), dp(d, 8));
            pillRef = new WeakReference<>(pill);
            applyPillVisual(pill, d);

            final FrameLayout.LayoutParams pillLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.START
            );
            int defLeft = Math.max(dp(d, 12), dm.widthPixels - dp(d, 114));
            int defTop = dp(d, 52);
            if (prefs != null && prefs.contains("pill_x") && prefs.contains("pill_y")) {
                pillLp.leftMargin = clamp((int) prefs.getDouble("pill_x", defLeft), dp(d, 8), Math.max(dp(d, 8), dm.widthPixels - dp(d, 96)));
                pillLp.topMargin = clamp((int) prefs.getDouble("pill_y", defTop), dp(d, 20), Math.max(dp(d, 20), dm.heightPixels - dp(d, 56)));
            } else {
                pillLp.leftMargin = defLeft;
                pillLp.topMargin = defTop;
            }
            pill.setLayoutParams(pillLp);

            // 2. Responsive Mod Panel (optimized for both Landscape & Portrait)
            final boolean isLandscape = dm.widthPixels > dm.heightPixels;
            int panelW = isLandscape ? Math.min(dp(d, 500), (int) (dm.widthPixels * 0.80f)) : Math.min(dp(d, 352), (int) (dm.widthPixels * 0.92f));
            int panelH = isLandscape ? Math.min(dp(d, 330), (int) (dm.heightPixels * 0.88f)) : Math.min(dp(d, 510), (int) (dm.heightPixels * 0.78f));

            final LinearLayout panel = new LinearLayout(activity);
            panel.setOrientation(LinearLayout.VERTICAL);
            panel.setBackground(pillBg(BG_OBSIDIAN, STROKE_SUBTLE, dp(d, 16)));
            panel.setPadding(dp(d, 12), dp(d, 10), dp(d, 12), dp(d, 10));
            panel.setLayoutParams(new FrameLayout.LayoutParams(panelW, panelH, Gravity.CENTER));
            panel.setVisibility(expanded ? View.VISIBLE : View.GONE);
            pill.setVisibility(expanded ? View.GONE : View.VISIBLE);

            // Header
            LinearLayout hdr = new LinearLayout(activity);
            hdr.setOrientation(LinearLayout.HORIZONTAL);
            hdr.setGravity(Gravity.CENTER_VERTICAL);
            hdr.setPadding(dp(d, 2), 0, dp(d, 2), dp(d, 6));

            TextView title = new TextView(activity);
            title.setText("ASA FORGE • MINDUSTRY");
            title.setTextSize(11.5f);
            title.setTypeface(null, Typeface.BOLD);
            title.setLetterSpacing(0.06f);
            title.setTextColor(LILAC_SOFT);
            title.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            hdr.addView(title);

            TextView minBtn = new TextView(activity);
            minBtn.setText("Minimize");
            minBtn.setTextSize(11f);
            minBtn.setTypeface(null, Typeface.BOLD);
            minBtn.setTextColor(TEXT_PRIMARY);
            minBtn.setPadding(dp(d, 10), dp(d, 4), dp(d, 10), dp(d, 4));
            minBtn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
            minBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    expanded = false;
                    panel.setVisibility(View.GONE);
                    pill.setVisibility(View.VISIBLE);
                    updatePillBadge();
                    uiHandler.removeCallbacks(uiTelemetryRefresher);
                }
            });
            hdr.addView(minBtn);
            panel.addView(hdr);

            // Live Status Line
            final TextView statusLine = new TextView(activity);
            statusLine.setText("Ready • Singleplayer Safe • Arc Thread Bridge");
            statusLine.setTextSize(10.5f);
            statusLine.setTextColor(EMERALD_OK);
            statusLine.setPadding(dp(d, 8), dp(d, 5), dp(d, 8), dp(d, 5));
            statusLine.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 8)));
            LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            slp.bottomMargin = dp(d, 8);
            statusLine.setLayoutParams(slp);
            panel.addView(statusLine);

            // 4-Tab Bar: Autoplay | Items | Unit/Rules | Speed/Info
            final LinearLayout tabBar = new LinearLayout(activity);
            tabBar.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
            );
            tlp.bottomMargin = dp(d, 8);
            tabBar.setLayoutParams(tlp);
            panel.addView(tabBar);

            // Scrollable Body
            final ScrollView bodyScroll = new ScrollView(activity);
            bodyScroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f
            ));
            final LinearLayout body = new LinearLayout(activity);
            body.setOrientation(LinearLayout.VERTICAL);
            bodyScroll.addView(body);
            panel.addView(bodyScroll);

            final String[] tabTitles = new String[]{"Autoplay", "Items", "Unit & Rules", "Speed & Info"};
            final Runnable[] renderRef = new Runnable[1];
            renderRef[0] = new Runnable() {
                @Override
                public void run() {
                    ensureGameUpdateHook(activity.getClassLoader());
                    tabBar.removeAllViews();
                    for (int i = 0; i < tabTitles.length; i++) {
                        final int idx = i;
                        TextView tabBtn = new TextView(activity);
                        tabBtn.setText(tabTitles[i]);
                        tabBtn.setTextSize(10.5f);
                        tabBtn.setTypeface(null, Typeface.BOLD);
                        tabBtn.setGravity(Gravity.CENTER);
                        tabBtn.setTextColor(idx == activeTab ? TEXT_PRIMARY : TEXT_SECONDARY);
                        tabBtn.setPadding(dp(d, 6), dp(d, 6), dp(d, 6), dp(d, 6));
                        tabBtn.setBackground(pillBg(
                            idx == activeTab ? VIOLET_PRIMARY : SURFACE_CARD,
                            idx == activeTab ? VIOLET_PRIMARY : STROKE_SUBTLE,
                            dp(d, 10)
                        ));
                        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                        if (i > 0) lp.leftMargin = dp(d, 5);
                        tabBtn.setLayoutParams(lp);
                        tabBtn.setOnClickListener(new View.OnClickListener() {
                            @Override
                            public void onClick(View v) {
                                activeTab = idx;
                                renderRef[0].run();
                            }
                        });
                        tabBar.addView(tabBtn);
                    }

                    body.removeAllViews();
                    if (activeTab == 0) {
                        renderAutoplayTab(activity, ctx, body, statusLine, renderRef[0], d);
                    } else if (activeTab == 1) {
                        renderItemsTab(activity, body, statusLine, d);
                    } else if (activeTab == 2) {
                        renderUnitRulesTab(activity, body, statusLine, d);
                    } else {
                        renderSpeedInfoTab(activity, ctx, body, statusLine, d);
                    }
                }
            };
            renderRef[0].run();

            // Drag & Tap Handler with Magnetic Edge Snap
            pill.setOnTouchListener(new View.OnTouchListener() {
                private float downRawX, downRawY;
                private int startLeft, startTop;
                private boolean dragging;

                @Override
                public boolean onTouch(View v, MotionEvent ev) {
                    switch (ev.getActionMasked()) {
                        case MotionEvent.ACTION_DOWN:
                            downRawX = ev.getRawX();
                            downRawY = ev.getRawY();
                            startLeft = pillLp.leftMargin;
                            startTop = pillLp.topMargin;
                            dragging = false;
                            return true;
                        case MotionEvent.ACTION_MOVE:
                            int dx = (int) (ev.getRawX() - downRawX);
                            int dy = (int) (ev.getRawY() - downRawY);
                            if (Math.abs(dx) > dp(d, 6) || Math.abs(dy) > dp(d, 6)) {
                                dragging = true;
                            }
                            if (dragging) {
                                int maxX = Math.max(dp(d, 8), dm.widthPixels - v.getWidth() - dp(d, 8));
                                int maxY = Math.max(dp(d, 20), dm.heightPixels - v.getHeight() - dp(d, 20));
                                pillLp.leftMargin = clamp(startLeft + dx, dp(d, 8), maxX);
                                pillLp.topMargin = clamp(startTop + dy, dp(d, 20), maxY);
                                v.setLayoutParams(pillLp);
                            }
                            return true;
                        case MotionEvent.ACTION_UP:
                            if (!dragging) {
                                expanded = true;
                                pill.setVisibility(View.GONE);
                                panel.setVisibility(View.VISIBLE);
                                renderRef[0].run();
                                uiHandler.removeCallbacks(uiTelemetryRefresher);
                                uiHandler.postDelayed(uiTelemetryRefresher, 300L);
                            } else {
                                int maxX = Math.max(dp(d, 8), dm.widthPixels - v.getWidth() - dp(d, 8));
                                int snapX = (pillLp.leftMargin + v.getWidth() / 2 < dm.widthPixels / 2) ? dp(d, 8) : maxX;
                                pillLp.leftMargin = snapX;
                                v.setLayoutParams(pillLp);
                                if (prefs != null) {
                                    prefs.putDouble("pill_x", snapX);
                                    prefs.putDouble("pill_y", pillLp.topMargin);
                                }
                            }
                            return true;
                    }
                    return false;
                }
            });

            container.addView(pill);
            container.addView(panel);
            root.addView(container);
        } catch (Throwable t) {
            ctx.logError("Failed to attach Mindustry overlay", t);
        }
    }

    private void updatePillBadge() {
        final Activity act = activeActivityRef.get();
        final TextView pill = pillRef.get();
        if (act == null || pill == null) return;
        final float d = act.getResources().getDisplayMetrics().density;
        act.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                applyPillVisual(pill, d);
            }
        });
    }

    private void applyPillVisual(TextView pill, float d) {
        boolean anyAuto = autoPlayEnabled || autoBaseBuilder || autoRtsCommander;
        if (anyAuto && !multiplayerBlocked) {
            pill.setText("AF • AUTO");
            pill.setBackground(pillBg(EMERALD_BG, EMERALD_OK, dp(d, 22)));
        } else {
            pill.setText("AF • MND");
            pill.setBackground(pillBg(Color.parseColor("#E61A1230"), VIOLET_PRIMARY, dp(d, 22)));
        }
    }

    // ==================== TAB 1: AUTOPLAY ENGINE ====================

    private void renderAutoplayTab(
        final Activity activity,
        final AsaBridgeContext ctx,
        LinearLayout body,
        final TextView statusLine,
        final Runnable rerender,
        final float d
    ) {
        final AsaModulePreferences prefs = ctx.getPreferences();

        // Live Telemetry Card
        LinearLayout teleCard = makeCard(activity, d);
        final TextView teleTv = new TextView(activity);
        teleTv.setText(lastTelemetryText);
        teleTv.setTextSize(10.8f);
        teleTv.setTextColor(TEXT_PRIMARY);
        teleCard.addView(teleTv);
        telemetryRef = new WeakReference<>(teleTv);
        body.addView(teleCard);

        // Request an immediate telemetry snapshot on Arc thread
        runOnArcThread(activity, new Runnable() {
            @Override
            public void run() {
                refreshTelemetrySnapshot(activity.getClassLoader());
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        teleTv.setText(lastTelemetryText);
                    }
                });
            }
        }, null);

        // Master Autoplay Pilot Card
        LinearLayout pilotCard = makeCard(activity, d);
        pilotCard.addView(makeSwitchRow(
            activity,
            "Autoplay Ship Pilot (ON/OFF)",
            "Kendali otomatis unit player (singleplayer)",
            autoPlayEnabled,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    autoPlayEnabled = isChecked;
                    if (!isChecked) {
                        lastAutoAction = "Standby";
                        runOnArcThread(activity, new Runnable() {
                            @Override
                            public void run() {
                                stopPlayerUnitAutoActions(activity.getClassLoader());
                            }
                        }, null);
                    } else {
                        ensureGameUpdateHook(activity.getClassLoader());
                        runOnArcThread(activity, new Runnable() {
                            @Override
                            public void run() {
                                announceInGame(activity.getClassLoader(), "[#10B981]Asa Forge Autoplay: " + MODE_LABELS[autoPlayMode] + " ON");
                            }
                        }, null);
                    }
                    updatePillBadge();
                    statusLine.setTextColor(isChecked ? EMERALD_OK : TEXT_SECONDARY);
                    statusLine.setText(isChecked
                        ? "Autoplay aktif: " + MODE_LABELS[autoPlayMode]
                        : "Autoplay dimatikan (kendali manual)");
                }
            }
        ));

        // Mode Label
        TextView modeHdr = new TextView(activity);
        modeHdr.setText("Mode Autoplay Unit");
        modeHdr.setTextSize(10.5f);
        modeHdr.setTypeface(null, Typeface.BOLD);
        modeHdr.setTextColor(TEXT_SECONDARY);
        modeHdr.setPadding(0, dp(d, 6), 0, dp(d, 4));
        pilotCard.addView(modeHdr);

        // 5 Mode Chips in 2 tidy rows (3 + 2)
        LinearLayout mRow1 = new LinearLayout(activity);
        mRow1.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r1lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        r1lp.bottomMargin = dp(d, 5);
        mRow1.setLayoutParams(r1lp);

        LinearLayout mRow2 = new LinearLayout(activity);
        mRow2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams r2lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        r2lp.bottomMargin = dp(d, 4);
        mRow2.setLayoutParams(r2lp);

        for (int i = 0; i < MODE_LABELS.length; i++) {
            final int modeIdx = i;
            boolean sel = (autoPlayMode == modeIdx);
            TextView chip = new TextView(activity);
            chip.setText(MODE_LABELS[i]);
            chip.setTextSize(10.5f);
            chip.setTypeface(null, Typeface.BOLD);
            chip.setGravity(Gravity.CENTER);
            chip.setTextColor(sel ? TEXT_PRIMARY : TEXT_SECONDARY);
            chip.setPadding(dp(d, 6), dp(d, 6), dp(d, 6), dp(d, 6));
            chip.setBackground(pillBg(
                sel ? (autoPlayEnabled ? EMERALD_OK : VIOLET_PRIMARY) : SURFACE_ELEVATED,
                sel ? (autoPlayEnabled ? EMERALD_OK : VIOLET_PRIMARY) : STROKE_SUBTLE,
                dp(d, 8)
            ));
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            if ((i > 0 && i < 3) || i > 3) clp.leftMargin = dp(d, 5);
            chip.setLayoutParams(clp);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    autoPlayMode = modeIdx;
                    if (prefs != null) prefs.putDouble("autoplay_mode", modeIdx);
                    statusLine.setTextColor(EMERALD_OK);
                    statusLine.setText("Mode dipilih: " + MODE_LABELS[modeIdx]);
                    if (autoPlayEnabled) {
                        runOnArcThread(activity, new Runnable() {
                            @Override
                            public void run() {
                                announceInGame(activity.getClassLoader(), "[#10B981]Autoplay Mode: " + MODE_LABELS[modeIdx]);
                            }
                        }, null);
                    }
                    rerender.run();
                }
            });
            if (i < 3) mRow1.addView(chip); else mRow2.addView(chip);
        }
        pilotCard.addView(mRow1);
        pilotCard.addView(mRow2);
        body.addView(pilotCard);

        // Colony & Assist Card
        LinearLayout colonyCard = makeCard(activity, d);
        colonyCard.addView(makeSwitchRow(
            activity,
            "Auto-Base Builder (Colony AI)",
            "AI bawaan membangun drill, power & turret otomatis",
            autoBaseBuilder,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    autoBaseBuilder = isChecked;
                    if (isChecked) ensureGameUpdateHook(activity.getClassLoader());
                    updatePillBadge();
                    statusLine.setTextColor(isChecked ? EMERALD_OK : TEXT_SECONDARY);
                    statusLine.setText(isChecked ? "Auto-Base Builder AI aktif" : "Auto-Base Builder AI nonaktif");
                }
            }
        ));

        colonyCard.addView(makeSwitchRow(
            activity,
            "Auto-RTS Army Commander",
            "Perintahkan pasukan tempur tim secara otomatis",
            autoRtsCommander,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    autoRtsCommander = isChecked;
                    if (isChecked) ensureGameUpdateHook(activity.getClassLoader());
                    updatePillBadge();
                    statusLine.setTextColor(isChecked ? EMERALD_OK : TEXT_SECONDARY);
                    statusLine.setText(isChecked ? "Auto-RTS Commander aktif" : "Auto-RTS Commander nonaktif");
                }
            }
        ));

        colonyCard.addView(makeSwitchRow(
            activity,
            "Auto-Follow Camera",
            "Kamera mengikuti ship saat Autoplay (tanpa konflik sentuh)",
            autoFollowCamera,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    autoFollowCamera = isChecked;
                    if (prefs != null) prefs.putBoolean("autoplay_follow_cam", isChecked);
                }
            }
        ));

        colonyCard.addView(makeSwitchRow(
            activity,
            "Auto-Heal Ship & Core",
            "Jaga HP/Shield unit & lindungi Core saat Autoplay",
            autoHealEnabled,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                    autoHealEnabled = isChecked;
                    if (prefs != null) prefs.putBoolean("autoplay_heal", isChecked);
                    if (isChecked) ensureGameUpdateHook(activity.getClassLoader());
                }
            }
        ));
        body.addView(colonyCard);
    }

    // ==================== TAB 2: CORE & DYNAMIC ITEM SPAWNER ====================

    private void renderItemsTab(
        final Activity activity,
        LinearLayout body,
        final TextView statusLine,
        final float d
    ) {
        LinearLayout topCard = makeCard(activity, d);

        LinearLayout qRow = new LinearLayout(activity);
        qRow.setOrientation(LinearLayout.HORIZONTAL);
        qRow.addView(halfButton(activity, "Fill All (+1,000)", d, false, new Runnable() {
            @Override
            public void run() {
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = fillAllCoreItems(activity.getClassLoader(), 1000, false);
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        }));
        qRow.addView(halfButton(activity, "Max Core Storage", d, true, new Runnable() {
            @Override
            public void run() {
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = fillAllCoreItems(activity.getClassLoader(), 0, true);
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        }));
        topCard.addView(qRow);
        body.addView(topCard);

        LinearLayout listCard = makeCard(activity, d);
        final EditText search = new EditText(activity);
        search.setHint("Cari item (copper, silicon, titanium, beryllium...)");
        search.setHintTextColor(TEXT_SECONDARY);
        search.setTextColor(TEXT_PRIMARY);
        search.setTextSize(11.5f);
        search.setSingleLine(true);
        search.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
        search.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        slp.bottomMargin = dp(d, 8);
        search.setLayoutParams(slp);
        listCard.addView(search);

        final LinearLayout listBox = new LinearLayout(activity);
        listBox.setOrientation(LinearLayout.VERTICAL);
        listCard.addView(listBox);
        body.addView(listCard);

        final List<ItemEntry> loadedItems = new ArrayList<>();
        final Runnable populate = new Runnable() {
            @Override
            public void run() {
                listBox.removeAllViews();
                String q = search.getText().toString().trim().toLowerCase(Locale.US);
                if (loadedItems.isEmpty()) {
                    TextView empty = new TextView(activity);
                    empty.setText("Memuat daftar item Mindustry...");
                    empty.setTextSize(11f);
                    empty.setTextColor(TEXT_SECONDARY);
                    listBox.addView(empty);
                    return;
                }
                for (final ItemEntry it : loadedItems) {
                    if (!q.isEmpty()
                        && !it.displayName.toLowerCase(Locale.US).contains(q)
                        && !it.internalName.toLowerCase(Locale.US).contains(q)) {
                        continue;
                    }
                    LinearLayout row = new LinearLayout(activity);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(dp(d, 8), dp(d, 5), dp(d, 8), dp(d, 5));
                    row.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 8)));
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    );
                    rlp.bottomMargin = dp(d, 5);
                    row.setLayoutParams(rlp);

                    TextView nameTv = new TextView(activity);
                    nameTv.setText(it.displayName + " (" + it.currentCount + ")");
                    nameTv.setTextSize(11f);
                    nameTv.setTextColor(TEXT_PRIMARY);
                    nameTv.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                    row.addView(nameTv);

                    TextView btn500 = makeMiniBtn(activity, "+500", VIOLET_PRIMARY, d);
                    btn500.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            runOnArcThread(activity, new Runnable() {
                                @Override
                                public void run() {
                                    String msg = addSingleCoreItem(activity.getClassLoader(), it.internalName, it.displayName, 500);
                                    postStatus(activity, statusLine, msg);
                                }
                            }, statusLine);
                        }
                    });
                    row.addView(btn500);

                    TextView btn5k = makeMiniBtn(activity, "+5k", EMERALD_OK, d);
                    LinearLayout.LayoutParams b2lp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    );
                    b2lp.leftMargin = dp(d, 5);
                    btn5k.setLayoutParams(b2lp);
                    btn5k.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            runOnArcThread(activity, new Runnable() {
                                @Override
                                public void run() {
                                    String msg = addSingleCoreItem(activity.getClassLoader(), it.internalName, it.displayName, 5000);
                                    postStatus(activity, statusLine, msg);
                                }
                            }, statusLine);
                        }
                    });
                    row.addView(btn5k);

                    listBox.addView(row);
                }
            }
        };

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { populate.run(); }
            @Override public void afterTextChanged(Editable s) {}
        });

        runOnArcThread(activity, new Runnable() {
            @Override
            public void run() {
                final List<ItemEntry> fetched = readAllLoadedItems(activity.getClassLoader());
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        loadedItems.clear();
                        loadedItems.addAll(fetched);
                        populate.run();
                    }
                });
            }
        }, statusLine);
    }

    // ==================== TAB 3: UNIT & LOCAL MATCH RULES ====================

    private void renderUnitRulesTab(
        final Activity activity,
        LinearLayout body,
        final TextView statusLine,
        float d
    ) {
        LinearLayout actCard = makeCard(activity, d);

        actCard.addView(actionButton(activity, "Full Heal Ship + Max Shield", VIOLET_PRIMARY, d, new Runnable() {
            @Override
            public void run() {
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = healPlayerShip(activity.getClassLoader());
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        }));

        LinearLayout row1 = new LinearLayout(activity);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(halfButton(activity, "Repair All Buildings", d, false, new Runnable() {
            @Override
            public void run() {
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = repairAllFriendlyBuildings(activity.getClassLoader());
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        }));
        row1.addView(halfButton(activity, "Skip Next Wave", d, true, new Runnable() {
            @Override
            public void run() {
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = skipNextWave(activity.getClassLoader());
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        }));
        actCard.addView(row1);
        body.addView(actCard);

        // Local Match Rules Card
        LinearLayout rulesCard = makeCard(activity, d);
        boolean infRes = readRuleBoolQuiet(activity.getClassLoader(), "infiniteResources");
        boolean instBuild = readRuleBoolQuiet(activity.getClassLoader(), "instantBuild");
        boolean noCap = readRuleBoolQuiet(activity.getClassLoader(), "disableUnitCap");

        rulesCard.addView(makeSwitchRow(
            activity,
            "Sandbox / Infinite Resources",
            "Tanpa biaya resource saat membangun (local match)",
            infRes,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setInfiniteResourcesRule(activity.getClassLoader(), isChecked);
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));

        rulesCard.addView(makeSwitchRow(
            activity,
            "Instant Build",
            "Bangunan langsung jadi tanpa menunggu progres",
            instBuild,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setMatchBoolRule(activity.getClassLoader(), "instantBuild", isChecked, "Instant Build");
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));

        rulesCard.addView(makeSwitchRow(
            activity,
            "Unlimited Unit Cap",
            "Hilangkan batas maksimal jumlah unit pabrik",
            noCap,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setMatchBoolRule(activity.getClassLoader(), "disableUnitCap", isChecked, "Unlimited Unit Cap");
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));

        rulesCard.addView(makeSwitchRow(
            activity,
            "Team Boost 3x (Build / Mine / Damage)",
            "Percepat bangun, tambang & damage tim player 3x",
            false,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setTeamBoostMultipliers(activity.getClassLoader(), isChecked ? 3.0f : 1.0f);
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));

        body.addView(rulesCard);
    }

    // ==================== TAB 4: GAME SPEED, CAMERA & DIAGNOSTICS ====================

    private void renderSpeedInfoTab(
        final Activity activity,
        final AsaBridgeContext ctx,
        LinearLayout body,
        final TextView statusLine,
        float d
    ) {
        final AsaModulePreferences prefs = ctx.getPreferences();

        LinearLayout speedCard = makeCard(activity, d);
        final TextView spLbl = new TextView(activity);
        spLbl.setText(String.format(Locale.US, "Game Speed (Time.delta): %.2fx", desiredGameSpeed));
        spLbl.setTextSize(11.5f);
        spLbl.setTypeface(null, Typeface.BOLD);
        spLbl.setTextColor(TEXT_PRIMARY);
        speedCard.addView(spLbl);

        SeekBar sb = new SeekBar(activity);
        sb.setMax(14); // 0.50x to 4.00x in 0.25x steps
        sb.setProgress(clamp((int) Math.round((desiredGameSpeed - 0.5f) / 0.25f), 0, 14));
        sb.setProgressTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        sb.setThumbTintList(ColorStateList.valueOf(LILAC_SOFT));
        sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override
            public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
                double val = 0.5 + progress * 0.25;
                spLbl.setText(String.format(Locale.US, "Game Speed (Time.delta): %.2fx", val));
            }
            @Override public void onStartTrackingTouch(SeekBar seekBar) {}
            @Override
            public void onStopTrackingTouch(SeekBar seekBar) {
                final float val = (float) (0.5 + seekBar.getProgress() * 0.25);
                desiredGameSpeed = val;
                if (prefs != null) prefs.putDouble("game_speed", val);
                runOnArcThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = applyGameSpeed(activity.getClassLoader(), val);
                        postStatus(activity, statusLine, msg);
                    }
                }, statusLine);
            }
        });
        speedCard.addView(sb);

        speedCard.addView(makeSwitchRow(
            activity,
            "Disable Fog & Darkness",
            "Buka seluruh peta & matikan efek gelap lokal",
            false,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setDisableFogAndDarkness(activity.getClassLoader(), isChecked);
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));

        speedCard.addView(makeSwitchRow(
            activity,
            "Extended Camera Zoom",
            "Zoom-out jauh & zoom-in dekat (0.5x – 14x)",
            false,
            d,
            new CompoundButton.OnCheckedChangeListener() {
                @Override
                public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                    runOnArcThread(activity, new Runnable() {
                        @Override
                        public void run() {
                            String msg = setExtendedCameraZoom(activity.getClassLoader(), isChecked);
                            postStatus(activity, statusLine, msg);
                        }
                    }, statusLine);
                }
            }
        ));
        body.addView(speedCard);

        // Diagnostics Card
        LinearLayout infoCard = makeCard(activity, d);
        TextView infoTv = new TextView(activity);
        infoTv.setText(
            "Asa Forge Runtime Diagnostics\n" +
            "• Module: " + ctx.getModuleId() + " v" + ctx.getModuleVersion() + "\n" +
            "• API: v" + ctx.getAsaApiVersion() + " | SafeMode: " + ctx.isSafeModeActive() + "\n" +
            "• Update Hook: " + (updateHookInstalled.get() ? "Installed" : "Pending") + " | Autoplay Ticks: " + autoPlayTicks.get() + "\n" +
            "• Singleplayer Guard: " + (multiplayerBlocked ? "BLOCKED (MP Client)" : "Active (Local Only)") + "\n" +
            "• Dispatched Arc Ops: " + dispatchedOps.get() + "\n" +
            "• License: Clean-Room MPL-2.0 for GPL-3.0 Mindustry"
        );
        infoTv.setTextSize(10.5f);
        infoTv.setTextColor(TEXT_SECONDARY);
        infoCard.addView(infoTv);
        body.addView(infoCard);
    }

    // ==================== MINDUSTRY ARC THREAD & UPDATE HOOK ====================

    private void scheduleHookInstall(final Activity activity) {
        uiHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (activity == null || activity.isFinishing() || activity.isDestroyed()) return;
                ensureGameUpdateHook(activity.getClassLoader());
            }
        }, 1200L);
    }

    private void runOnArcThread(final Activity activity, final Runnable action, final TextView statusLine) {
        try {
            ClassLoader cl = activity.getClassLoader();
            Class<?> coreCls = cl.loadClass("arc.Core");
            Object app = coreCls.getField("app").get(null);
            if (app == null) {
                if (statusLine != null) postStatus(activity, statusLine, "WARN: Mindustry engine belum siap");
                return;
            }
            Method postM = app.getClass().getMethod("post", Runnable.class);
            postM.invoke(app, new Runnable() {
                @Override
                public void run() {
                    try {
                        dispatchedOps.incrementAndGet();
                        action.run();
                    } catch (Throwable t) {
                        if (bridgeCtx != null) bridgeCtx.logError("Arc thread op failed", t);
                    }
                }
            });
        } catch (Throwable t) {
            if (statusLine != null) {
                postStatus(activity, statusLine, "ERR: " + t.getClass().getSimpleName());
            }
        }
    }

    private void ensureGameUpdateHook(final ClassLoader cl) {
        if (updateHookInstalled.get()) return;
        try {
            Class<?> coreCls = cl.loadClass("arc.Core");
            Object app = coreCls.getField("app").get(null);
            if (app == null) return;
            Method postM = app.getClass().getMethod("post", Runnable.class);
            postM.invoke(app, new Runnable() {
                @Override
                public void run() {
                    if (!updateHookInstalled.compareAndSet(false, true)) return;
                    try {
                        Class<?> eventsCls = cl.loadClass("arc.Events");
                        Class<?> triggerCls = cl.loadClass("mindustry.game.EventType$Trigger");
                        Object beforeUpdate = triggerCls.getField("beforeGameUpdate").get(null);
                        Method runM = eventsCls.getMethod("run", Object.class, Runnable.class);
                        runM.invoke(null, beforeUpdate, new Runnable() {
                            @Override
                            public void run() {
                                onMindustryGameFrame(cl);
                            }
                        });
                        if (Math.abs(desiredGameSpeed - 1.0f) > 0.01f) {
                            applyGameSpeed(cl, desiredGameSpeed);
                        }
                        if (bridgeCtx != null) {
                            bridgeCtx.logInfo("Mindustry Trigger.beforeGameUpdate hook installed.");
                        }
                    } catch (Throwable t) {
                        updateHookInstalled.set(false);
                        if (bridgeCtx != null) bridgeCtx.logError("Failed installing Mindustry update hook", t);
                    }
                }
            });
        } catch (Throwable ignored) {}
    }

    // ==================== REAL-TIME AUTOPLAY TICK (ARC THREAD) ====================

    private void onMindustryGameFrame(ClassLoader cl) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            if (state == null) return;
            boolean playing = (Boolean) state.getClass().getMethod("isPlaying").invoke(state);
            if (!playing) {
                if ((telemetryFrameDivider++ % 30) == 0) {
                    lastTelemetryText = "Di menu / jeda — masuk ke peta singleplayer untuk Autoplay.";
                }
                return;
            }

            // Compliance Guard: strictly singleplayer/local-only!
            Object net = varsCls.getField("net").get(null);
            boolean isMpClient = net != null && (Boolean) net.getClass().getMethod("client").invoke(net);
            if (isMpClient) {
                if (!multiplayerBlocked) {
                    multiplayerBlocked = true;
                    updatePillBadge();
                }
                lastAutoAction = "Paused (Multiplayer Guard)";
                if ((telemetryFrameDivider++ % 20) == 0) {
                    lastTelemetryText = "Multiplayer terdeteksi — Autoplay & aturan lokal otomatis dijeda.";
                }
                return;
            } else if (multiplayerBlocked) {
                multiplayerBlocked = false;
                updatePillBadge();
            }

            Object player = varsCls.getField("player").get(null);
            if (player == null) return;
            Object unit = player.getClass().getMethod("unit").invoke(player);
            Object team = player.getClass().getMethod("team").invoke(player);
            if (team == null) return;

            // 1. Optional Auto-Heal Ship & Core
            if (autoHealEnabled) {
                tickAutoHeal(unit, team);
            }

            // 2. Optional Colony Auto-Base Builder AI (native BaseBuilderAI)
            if (autoBaseBuilder) {
                tickBaseBuilderAi(cl, team);
            }

            // 3. Optional Auto-RTS Army Commander (native RtsAI)
            if (autoRtsCommander) {
                tickRtsCommanderAi(cl, team);
            }

            // 4. Player Ship Autopilot
            boolean playerDead = (Boolean) player.getClass().getMethod("dead").invoke(player);
            if (autoPlayEnabled && unit != null && !playerDead) {
                autoPlayTicks.incrementAndGet();
                tickPlayerAutopilot(cl, varsCls, player, unit, team);

                // Smoothly follow camera if enabled & user isn't currently dragging screen
                if (autoFollowCamera) {
                    tickCameraFollow(cl, unit);
                }
            }

            // 5. Periodic telemetry snapshot (every ~20 frames)
            if (expanded && (telemetryFrameDivider++ % 20) == 0) {
                refreshTelemetrySnapshot(cl);
            }
        } catch (Throwable t) {
            // Never crash Mindustry's render loop!
            if ((telemetryFrameDivider++ % 120) == 0 && bridgeCtx != null) {
                bridgeCtx.logError("Autoplay frame exception", t);
            }
        }
    }

    private void tickPlayerAutopilot(
        ClassLoader cl,
        Class<?> varsCls,
        Object player,
        Object unit,
        Object team
    ) throws Throwable {
        float ux = unit.getClass().getField("x").getFloat(unit);
        float uy = unit.getClass().getField("y").getFloat(unit);
        int chosenMode = autoPlayMode;

        if (chosenMode == MODE_SMART) {
            // Priority 1: Nearby enemy within 420 world units -> Auto Combat
            Object enemy = findClosestEnemyTarget(cl, team, ux, uy, 420f);
            if (enemy != null) {
                chosenMode = MODE_COMBAT;
                lastAutoAction = "Smart -> Combat (menyerang musuh)";
            } else if (hasPendingBuildsOrRebuilds(unit, team) && canUnitBuild(unit)) {
                chosenMode = MODE_BUILD;
                lastAutoAction = "Smart -> Build / Rebuild";
            } else if (hasDamagedFriendlyBuilding(cl, team, ux, uy) && canUnitHeal(unit)) {
                chosenMode = MODE_REPAIR;
                lastAutoAction = "Smart -> Repair bangunan";
            } else if (canUnitMine(unit)) {
                chosenMode = MODE_MINE;
                lastAutoAction = "Smart -> Mine & Deposit";
            } else {
                chosenMode = MODE_COMBAT;
                lastAutoAction = "Smart -> Patrol";
            }
        } else {
            lastAutoAction = MODE_LABELS[clamp(chosenMode, 0, MODE_LABELS.length - 1)] + " aktif";
        }

        Object ai;
        switch (chosenMode) {
            case MODE_MINE:
                ai = getOrCreateAi(cl, "mindustry.ai.types.MinerAI", 1);
                ensureMinerTargetItem(cl, varsCls, ai, unit, team);
                break;
            case MODE_BUILD:
                ai = getOrCreateAi(cl, "mindustry.ai.types.BuilderAI", 2);
                break;
            case MODE_REPAIR:
                if (hasDamagedFriendlyBuilding(cl, team, ux, uy)) {
                    ai = getOrCreateAi(cl, "mindustry.ai.types.RepairAI", 3);
                } else {
                    ai = getOrCreateAi(cl, "mindustry.ai.types.BuilderAI", 2);
                    lastAutoAction = "Auto Repair -> standby (semua utuh)";
                }
                break;
            case MODE_COMBAT:
            default:
                ai = getOrCreateAi(cl, "mindustry.ai.types.FlyingAI", 4);
                break;
        }

        if (ai == null) return;
        Class<?> unitCls = cl.loadClass("mindustry.gen.Unit");
        ai.getClass().getMethod("unit", unitCls).invoke(ai, unit);
        ai.getClass().getMethod("updateUnit").invoke(ai);

        // Keep Player.shooting in sync so MobileInput doesn't cancel autopilot weapons
        try {
            boolean shooting = unit.getClass().getField("isShooting").getBoolean(unit);
            player.getClass().getField("shooting").setBoolean(player, shooting);
        } catch (Throwable ignored) {}
    }

    private Object getOrCreateAi(ClassLoader cl, String className, int slot) throws Throwable {
        if (slot == 1 && cachedMinerAi != null) return cachedMinerAi;
        if (slot == 2 && cachedBuilderAi != null) return cachedBuilderAi;
        if (slot == 3 && cachedRepairAi != null) return cachedRepairAi;
        if (slot == 4 && cachedFlyingAi != null) return cachedFlyingAi;

        Object inst = cl.loadClass(className).getDeclaredConstructor().newInstance();
        if (slot == 1) cachedMinerAi = inst;
        else if (slot == 2) cachedBuilderAi = inst;
        else if (slot == 3) cachedRepairAi = inst;
        else if (slot == 4) cachedFlyingAi = inst;
        return inst;
    }

    /**
     * Ensures MinerAI picks the scarcest minable floor/wall ore on BOTH Serpulo and Erekir
     * even if the player unit's mineItems list is empty.
     */
    private void ensureMinerTargetItem(
        ClassLoader cl,
        Class<?> varsCls,
        Object minerAi,
        Object unit,
        Object team
    ) {
        try {
            Field targetItemF = minerAi.getClass().getField("targetItem");
            if (targetItemF.get(minerAi) != null) return;

            Object indexer = varsCls.getField("indexer").get(null);
            Object content = varsCls.getField("content").get(null);
            Object core = team.getClass().getMethod("core").invoke(team);
            if (indexer == null || content == null || core == null) return;

            Object coreItems = core.getClass().getField("items").get(core);
            Object unitType = unit.getClass().getField("type").get(unit);
            boolean mineFloor = unitType.getClass().getField("mineFloor").getBoolean(unitType);
            boolean mineWalls = unitType.getClass().getField("mineWalls").getBoolean(unitType);

            Object itemsSeq = content.getClass().getMethod("items").invoke(content);
            int sz = itemsSeq.getClass().getField("size").getInt(itemsSeq);
            Object[] arr = (Object[]) itemsSeq.getClass().getField("items").get(itemsSeq);

            Class<?> itemCls = cl.loadClass("mindustry.type.Item");
            Method canMineItemM = unit.getClass().getMethod("canMine", itemCls);
            Method hasOreM = indexer.getClass().getMethod("hasOre", itemCls);
            Method hasWallOreM = indexer.getClass().getMethod("hasWallOre", itemCls);
            Method getCountM = coreItems.getClass().getMethod("get", itemCls);

            Object bestItem = null;
            int bestCount = Integer.MAX_VALUE;
            for (int i = 0; i < sz; i++) {
                Object it = arr[i];
                if (it == null) continue;
                boolean canMine = (Boolean) canMineItemM.invoke(unit, it);
                if (!canMine) continue;
                boolean present = (mineFloor && (Boolean) hasOreM.invoke(indexer, it))
                    || (mineWalls && (Boolean) hasWallOreM.invoke(indexer, it));
                if (!present) continue;
                int count = (Integer) getCountM.invoke(coreItems, it);
                if (count < bestCount) {
                    bestCount = count;
                    bestItem = it;
                }
            }
            if (bestItem != null) {
                targetItemF.set(minerAi, bestItem);
            }
        } catch (Throwable ignored) {}
    }

    private void tickBaseBuilderAi(ClassLoader cl, Object team) {
        try {
            Object teamData = team.getClass().getMethod("data").invoke(team);
            if (teamData == null) return;
            if (cachedBaseBuilderAi == null || cachedBaseBuilderTeamData != teamData) {
                Class<?> teamDataCls = cl.loadClass("mindustry.game.Teams$TeamData");
                Class<?> baseAiCls = cl.loadClass("mindustry.ai.BaseBuilderAI");
                Constructor<?> ctor = baseAiCls.getDeclaredConstructor(teamDataCls);
                cachedBaseBuilderAi = ctor.newInstance(teamData);
                cachedBaseBuilderTeamData = teamData;
            }
            cachedBaseBuilderAi.getClass().getMethod("update").invoke(cachedBaseBuilderAi);
        } catch (Throwable ignored) {}
    }

    private void tickRtsCommanderAi(ClassLoader cl, Object team) {
        try {
            Object teamData = team.getClass().getMethod("data").invoke(team);
            if (teamData == null) return;
            if (cachedRtsAi == null || cachedRtsTeamData != teamData) {
                Class<?> teamDataCls = cl.loadClass("mindustry.game.Teams$TeamData");
                Class<?> rtsAiCls = cl.loadClass("mindustry.ai.RtsAI");
                Constructor<?> ctor = rtsAiCls.getDeclaredConstructor(teamDataCls);
                cachedRtsAi = ctor.newInstance(teamData);
                cachedRtsTeamData = teamData;
            }
            cachedRtsAi.getClass().getMethod("update").invoke(cachedRtsAi);
        } catch (Throwable ignored) {}
    }

    private void tickCameraFollow(ClassLoader cl, Object unit) {
        try {
            Class<?> coreCls = cl.loadClass("arc.Core");
            Object input = coreCls.getField("input").get(null);
            if (input != null && (Boolean) input.getClass().getMethod("isTouched").invoke(input)) {
                return; // Respect player touch/pan!
            }
            Object cam = coreCls.getField("camera").get(null);
            if (cam == null) return;
            Object pos = cam.getClass().getField("position").get(cam);
            float ux = unit.getClass().getField("x").getFloat(unit);
            float uy = unit.getClass().getField("y").getFloat(unit);
            Field pxF = pos.getClass().getField("x");
            Field pyF = pos.getClass().getField("y");
            float cx = pxF.getFloat(pos);
            float cy = pyF.getFloat(pos);
            pxF.setFloat(pos, cx + (ux - cx) * 0.22f);
            pyF.setFloat(pos, cy + (uy - cy) * 0.22f);
        } catch (Throwable ignored) {}
    }

    private void tickAutoHeal(Object unit, Object team) {
        try {
            if (unit != null) {
                float maxHp = unit.getClass().getField("maxHealth").getFloat(unit);
                unit.getClass().getField("health").setFloat(unit, maxHp);
                Field shieldF = unit.getClass().getField("shield");
                float curShield = shieldF.getFloat(unit);
                if (curShield < maxHp * 0.5f) {
                    shieldF.setFloat(unit, maxHp * 0.75f);
                }
            }
            Object core = team.getClass().getMethod("core").invoke(team);
            if (core != null) {
                float cHp = core.getClass().getField("health").getFloat(core);
                float cMax = core.getClass().getField("maxHealth").getFloat(core);
                if (cHp < cMax * 0.75f) {
                    core.getClass().getMethod("heal").invoke(core);
                }
            }
        } catch (Throwable ignored) {}
    }

    private void stopPlayerUnitAutoActions(ClassLoader cl) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object player = varsCls.getField("player").get(null);
            if (player == null) return;
            player.getClass().getField("shooting").setBoolean(player, false);
            Object unit = player.getClass().getMethod("unit").invoke(player);
            if (unit != null) {
                unit.getClass().getField("mineTile").set(unit, null);
                unit.getClass().getMethod("controlWeapons", boolean.class).invoke(unit, false);
            }
        } catch (Throwable ignored) {}
    }

    // ==================== HELPER QUERIES FOR SMART AUTOPLAY ====================

    private Object findClosestEnemyTarget(ClassLoader cl, Object team, float x, float y, float range) {
        try {
            Class<?> unitsCls = cl.loadClass("mindustry.entities.Units");
            Class<?> teamCls = cl.loadClass("mindustry.game.Team");
            Method m = unitsCls.getMethod("closestTarget", teamCls, float.class, float.class, float.class);
            return m.invoke(null, team, x, y, range);
        } catch (Throwable t) {
            return null;
        }
    }

    private boolean hasPendingBuildsOrRebuilds(Object unit, Object team) {
        try {
            Object plans = unit.getClass().getField("plans").get(unit);
            if (plans != null && plans.getClass().getField("size").getInt(plans) > 0) {
                return true;
            }
            Object teamData = team.getClass().getMethod("data").invoke(team);
            if (teamData != null) {
                Object teamPlans = teamData.getClass().getField("plans").get(teamData);
                if (teamPlans != null && teamPlans.getClass().getField("size").getInt(teamPlans) > 0) {
                    return true;
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private boolean hasDamagedFriendlyBuilding(ClassLoader cl, Object team, float x, float y) {
        try {
            Class<?> unitsCls = cl.loadClass("mindustry.entities.Units");
            Class<?> teamCls = cl.loadClass("mindustry.game.Team");
            Object b = unitsCls.getMethod("findDamagedTile", teamCls, float.class, float.class).invoke(null, team, x, y);
            return b != null;
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean canUnitBuild(Object unit) {
        try {
            return (Boolean) unit.getClass().getMethod("canBuild").invoke(unit);
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean canUnitMine(Object unit) {
        try {
            return (Boolean) unit.getClass().getMethod("canMine").invoke(unit);
        } catch (Throwable t) {
            return false;
        }
    }

    private boolean canUnitHeal(Object unit) {
        try {
            Object type = unit.getClass().getField("type").get(unit);
            return type != null && type.getClass().getField("canHeal").getBoolean(type);
        } catch (Throwable t) {
            return false;
        }
    }

    private void refreshTelemetrySnapshot(ClassLoader cl) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            Object player = varsCls.getField("player").get(null);
            if (state == null || player == null) {
                lastTelemetryText = "Engine belum aktif.";
                return;
            }
            boolean playing = (Boolean) state.getClass().getMethod("isPlaying").invoke(state);
            if (!playing) {
                lastTelemetryText = "Status: Menu / Pause — mulai peta singleplayer.";
                return;
            }
            int wave = state.getClass().getField("wave").getInt(state);
            int enemies = state.getClass().getField("enemies").getInt(state);
            Object unit = player.getClass().getMethod("unit").invoke(player);
            String unitName = "None";
            int hp = 0, maxHp = 0, shield = 0;
            if (unit != null) {
                hp = Math.round(unit.getClass().getField("health").getFloat(unit));
                maxHp = Math.round(unit.getClass().getField("maxHealth").getFloat(unit));
                shield = Math.round(unit.getClass().getField("shield").getFloat(unit));
                Object uType = unit.getClass().getField("type").get(unit);
                if (uType != null) {
                    Object loc = uType.getClass().getField("localizedName").get(uType);
                    unitName = loc != null ? loc.toString() : uType.getClass().getField("name").get(uType).toString();
                }
            }
            lastTelemetryText = String.format(
                Locale.US,
                "Wave %d | Musuh: %d | Unit: %s (%d/%d HP +%d Shd)\nAutoplay: %s (%s)",
                wave, enemies, unitName, hp, maxHp, shield,
                autoPlayEnabled ? "ON" : "OFF",
                lastAutoAction
            );
        } catch (Throwable t) {
            lastTelemetryText = "Menunggu sesi Mindustry...";
        }
    }

    // ==================== TOOLKIT ACTIONS (ITEMS, UNIT, RULES, SPEED) ====================

    private String checkSingleplayerActive(ClassLoader cl) throws Throwable {
        Class<?> varsCls = cl.loadClass("mindustry.Vars");
        Object state = varsCls.getField("state").get(null);
        if (state == null || !(Boolean) state.getClass().getMethod("isGame").invoke(state)) {
            return "WARN: Masuk ke peta game terlebih dahulu!";
        }
        Object net = varsCls.getField("net").get(null);
        if (net != null && (Boolean) net.getClass().getMethod("client").invoke(net)) {
            return "WARN: Fitur ini dinonaktifkan pada server multiplayer.";
        }
        return null;
    }

    private List<ItemEntry> readAllLoadedItems(ClassLoader cl) {
        List<ItemEntry> out = new ArrayList<>();
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object content = varsCls.getField("content").get(null);
            if (content == null) return out;
            Object itemsSeq = content.getClass().getMethod("items").invoke(content);
            int sz = itemsSeq.getClass().getField("size").getInt(itemsSeq);
            Object[] arr = (Object[]) itemsSeq.getClass().getField("items").get(itemsSeq);

            Object coreItems = null;
            Method getCountM = null;
            try {
                Object player = varsCls.getField("player").get(null);
                Object team = player != null ? player.getClass().getMethod("team").invoke(player) : null;
                Object core = team != null ? team.getClass().getMethod("core").invoke(team) : null;
                if (core != null) {
                    coreItems = core.getClass().getField("items").get(core);
                    getCountM = coreItems.getClass().getMethod("get", cl.loadClass("mindustry.type.Item"));
                }
            } catch (Throwable ignored) {}

            for (int i = 0; i < sz; i++) {
                Object it = arr[i];
                if (it == null) continue;
                String internal = String.valueOf(it.getClass().getField("name").get(it));
                Object locObj = it.getClass().getField("localizedName").get(it);
                String display = locObj != null ? locObj.toString() : internal;
                int cnt = 0;
                if (coreItems != null && getCountM != null) {
                    cnt = (Integer) getCountM.invoke(coreItems, it);
                }
                out.add(new ItemEntry(internal, display, cnt));
            }
        } catch (Throwable ignored) {}
        return out;
    }

    private String fillAllCoreItems(ClassLoader cl, int addAmount, boolean fillMax) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object player = varsCls.getField("player").get(null);
            Object team = player.getClass().getMethod("team").invoke(player);
            Object core = team.getClass().getMethod("core").invoke(team);
            if (core == null) return "WARN: Core tim belum ditemukan!";

            Object coreItems = core.getClass().getField("items").get(core);
            Object content = varsCls.getField("content").get(null);
            Object itemsSeq = content.getClass().getMethod("items").invoke(content);
            int sz = itemsSeq.getClass().getField("size").getInt(itemsSeq);
            Object[] arr = (Object[]) itemsSeq.getClass().getField("items").get(itemsSeq);

            Class<?> itemCls = cl.loadClass("mindustry.type.Item");
            Method setM = coreItems.getClass().getMethod("set", itemCls, int.class);
            Method addM = coreItems.getClass().getMethod("add", itemCls, int.class);
            Method maxAccM = core.getClass().getMethod("getMaximumAccepted", itemCls);

            int updated = 0;
            for (int i = 0; i < sz; i++) {
                Object it = arr[i];
                if (it == null) continue;
                int cap = (Integer) maxAccM.invoke(core, it);
                if (cap <= 0) cap = 4000;
                if (fillMax) {
                    setM.invoke(coreItems, it, cap);
                } else {
                    addM.invoke(coreItems, it, addAmount);
                }
                updated++;
            }
            announceInGame(cl, fillMax ? "[#10B981]Core Storage diisi penuh!" : "[#10B981]+" + addAmount + " semua item Core!");
            return "OK: " + (fillMax ? "Core penuh (" : "+" + addAmount + " ke ") + updated + " jenis item";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    private String addSingleCoreItem(ClassLoader cl, String internalName, String displayName, int amount) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object content = varsCls.getField("content").get(null);
            Object item = content.getClass().getMethod("item", String.class).invoke(content, internalName);
            if (item == null) return "WARN: Item tidak ditemukan: " + internalName;

            Object player = varsCls.getField("player").get(null);
            Object team = player.getClass().getMethod("team").invoke(player);
            Object core = team.getClass().getMethod("core").invoke(team);
            if (core == null) return "WARN: Core tim belum ditemukan!";

            Object coreItems = core.getClass().getField("items").get(core);
            Class<?> itemCls = cl.loadClass("mindustry.type.Item");
            coreItems.getClass().getMethod("add", itemCls, int.class).invoke(coreItems, item, amount);
            int total = (Integer) coreItems.getClass().getMethod("get", itemCls).invoke(coreItems, item);
            announceInGame(cl, "[#10B981]+" + amount + " " + displayName + " (total " + total + ")");
            return "OK: +" + amount + " " + displayName + " (total " + total + ")";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String healPlayerShip(ClassLoader cl) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object player = varsCls.getField("player").get(null);
            Object unit = player.getClass().getMethod("unit").invoke(player);
            if (unit == null) return "WARN: Unit player belum aktif!";
            float maxHp = unit.getClass().getField("maxHealth").getFloat(unit);
            unit.getClass().getField("health").setFloat(unit, maxHp);
            unit.getClass().getField("shield").setFloat(unit, maxHp);
            announceInGame(cl, "[#10B981]Unit HP penuh + Shield +" + Math.round(maxHp));
            return "OK: HP " + Math.round(maxHp) + " & Shield +" + Math.round(maxHp);
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String repairAllFriendlyBuildings(ClassLoader cl) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object player = varsCls.getField("player").get(null);
            Object team = player.getClass().getMethod("team").invoke(player);
            Object teamData = team.getClass().getMethod("data").invoke(team);
            Object bSeq = teamData.getClass().getField("buildings").get(teamData);
            int sz = bSeq.getClass().getField("size").getInt(bSeq);
            Object[] arr = (Object[]) bSeq.getClass().getField("items").get(bSeq);
            int healed = 0;
            for (int i = 0; i < sz; i++) {
                Object b = arr[i];
                if (b == null) continue;
                boolean dmg = (Boolean) b.getClass().getMethod("damaged").invoke(b);
                if (dmg) {
                    b.getClass().getMethod("heal").invoke(b);
                    healed++;
                }
            }
            announceInGame(cl, "[#10B981]Memperbaiki " + healed + " bangunan tim!");
            return "OK: " + healed + " bangunan diperbaiki (dari " + sz + " total)";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String skipNextWave(ClassLoader cl) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object logic = varsCls.getField("logic").get(null);
            logic.getClass().getMethod("runWave").invoke(logic);
            Object state = varsCls.getField("state").get(null);
            int wave = state.getClass().getField("wave").getInt(state);
            return "OK: Wave diluncurkan (Wave #" + wave + ")";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private boolean readRuleBoolQuiet(ClassLoader cl, String fieldName) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            Object rules = state != null ? state.getClass().getField("rules").get(state) : null;
            return rules != null && rules.getClass().getField(fieldName).getBoolean(rules);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private String setInfiniteResourcesRule(ClassLoader cl, boolean enabled) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            Object rules = state.getClass().getField("rules").get(state);
            rules.getClass().getField("infiniteResources").setBoolean(rules, enabled);
            Object player = varsCls.getField("player").get(null);
            Object team = player.getClass().getMethod("team").invoke(player);
            Object teamRule = team.getClass().getMethod("rules").invoke(team);
            teamRule.getClass().getField("infiniteResources").setBoolean(teamRule, enabled);
            return "OK: Infinite Resources " + (enabled ? "ON" : "OFF");
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String setMatchBoolRule(ClassLoader cl, String fieldName, boolean enabled, String label) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            Object rules = state.getClass().getField("rules").get(state);
            rules.getClass().getField(fieldName).setBoolean(rules, enabled);
            return "OK: " + label + " " + (enabled ? "ON" : "OFF");
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String setTeamBoostMultipliers(ClassLoader cl, float mult) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object player = varsCls.getField("player").get(null);
            Object team = player.getClass().getMethod("team").invoke(player);
            Object teamRule = team.getClass().getMethod("rules").invoke(team);
            teamRule.getClass().getField("buildSpeedMultiplier").setFloat(teamRule, mult);
            teamRule.getClass().getField("unitMineSpeedMultiplier").setFloat(teamRule, mult);
            teamRule.getClass().getField("unitDamageMultiplier").setFloat(teamRule, mult);
            teamRule.getClass().getField("blockDamageMultiplier").setFloat(teamRule, mult);
            return String.format(Locale.US, "OK: Team Boost %.1fx", mult);
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String applyGameSpeed(ClassLoader cl, final float multiplier) {
        try {
            Class<?> timeCls = cl.loadClass("arc.util.Time");
            Class<?> floatpCls = cl.loadClass("arc.func.Floatp");
            Field deltaImplF = timeCls.getDeclaredField("deltaimpl");
            deltaImplF.setAccessible(true);

            if (originalDeltaProvider == null) {
                originalDeltaProvider = deltaImplF.get(null);
            }
            appliedSpeedMultiplier = multiplier;

            if (Math.abs(multiplier - 1.0f) < 0.01f && originalDeltaProvider != null) {
                timeCls.getMethod("setDeltaProvider", floatpCls).invoke(null, originalDeltaProvider);
                return "OK: Game Speed reset ke 1.00x";
            }

            final Object baseProvider = originalDeltaProvider;
            final Method getM = floatpCls.getMethod("get");
            Object proxy = Proxy.newProxyInstance(cl, new Class<?>[]{floatpCls}, new InvocationHandler() {
                @Override
                public Object invoke(Object p, Method method, Object[] args) throws Throwable {
                    if ("get".equals(method.getName())) {
                        float base = baseProvider != null ? (Float) getM.invoke(baseProvider) : 1.0f;
                        // Keep normal 1x when on multiplayer client
                        float m = multiplayerBlocked ? 1.0f : appliedSpeedMultiplier;
                        return base * m;
                    }
                    return null;
                }
            });
            timeCls.getMethod("setDeltaProvider", floatpCls).invoke(null, proxy);
            return String.format(Locale.US, "OK: Game Speed %.2fx", multiplier);
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String setDisableFogAndDarkness(ClassLoader cl, boolean disable) {
        try {
            String guard = checkSingleplayerActive(cl);
            if (guard != null) return guard;

            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object state = varsCls.getField("state").get(null);
            Object rules = state.getClass().getField("rules").get(state);
            rules.getClass().getField("fog").setBoolean(rules, !disable);
            rules.getClass().getField("lighting").setBoolean(rules, !disable);
            varsCls.getField("enableDarkness").setBoolean(null, !disable);
            return "OK: Fog & Darkness " + (disable ? "dimatikan" : "dipulihkan");
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String setExtendedCameraZoom(ClassLoader cl, boolean extended) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object renderer = varsCls.getField("renderer").get(null);
            if (renderer == null) return "WARN: Renderer belum siap";
            renderer.getClass().getField("minZoom").setFloat(renderer, extended ? 0.45f : 1.5f);
            renderer.getClass().getField("maxZoom").setFloat(renderer, extended ? 14.0f : 6.0f);
            return "OK: Camera Zoom " + (extended ? "Extended (0.45x - 14x)" : "Default");
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private void announceInGame(ClassLoader cl, String text) {
        try {
            Class<?> varsCls = cl.loadClass("mindustry.Vars");
            Object ui = varsCls.getField("ui").get(null);
            if (ui != null) {
                ui.getClass().getMethod("announce", String.class, float.class).invoke(ui, text, 2.2f);
            }
        } catch (Throwable ignored) {}
    }

    // ==================== UI BUILDER HELPERS ====================

    private void postStatus(final Activity activity, final TextView statusLine, final String msg) {
        if (activity == null || statusLine == null) return;
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                if (msg.startsWith("OK:")) statusLine.setTextColor(EMERALD_OK);
                else if (msg.startsWith("WARN:")) statusLine.setTextColor(AMBER_WARN);
                else statusLine.setTextColor(ROSE_ERR);
                statusLine.setText(msg);
            }
        });
    }

    private LinearLayout makeCard(Activity activity, float d) {
        LinearLayout card = new LinearLayout(activity);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 12)));
        card.setPadding(dp(d, 10), dp(d, 9), dp(d, 10), dp(d, 9));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lp.bottomMargin = dp(d, 8);
        card.setLayoutParams(lp);
        return card;
    }

    private LinearLayout makeSwitchRow(
        Activity activity,
        String title,
        String subtitle,
        boolean checked,
        float d,
        CompoundButton.OnCheckedChangeListener listener
    ) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(d, 4), 0, dp(d, 4));

        LinearLayout textCol = new LinearLayout(activity);
        textCol.setOrientation(LinearLayout.VERTICAL);
        textCol.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView tTv = new TextView(activity);
        tTv.setText(title);
        tTv.setTextSize(11.3f);
        tTv.setTypeface(null, Typeface.BOLD);
        tTv.setTextColor(TEXT_PRIMARY);
        textCol.addView(tTv);

        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sTv = new TextView(activity);
            sTv.setText(subtitle);
            sTv.setTextSize(9.8f);
            sTv.setTextColor(TEXT_SECONDARY);
            textCol.addView(sTv);
        }

        Switch sw = new Switch(activity);
        sw.setChecked(checked);
        sw.setThumbTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        sw.setTrackTintList(ColorStateList.valueOf(SURFACE_ELEVATED));
        sw.setOnCheckedChangeListener(listener);

        row.addView(textCol);
        row.addView(sw);
        return row;
    }

    private TextView actionButton(Activity activity, String label, int bgColor, float d, final Runnable onClick) {
        TextView btn = new TextView(activity);
        btn.setText(label);
        btn.setTextSize(11.5f);
        btn.setTypeface(null, Typeface.BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setTextColor(TEXT_PRIMARY);
        btn.setPadding(dp(d, 10), dp(d, 8), dp(d, 10), dp(d, 8));
        btn.setBackground(pillBg(bgColor, bgColor, dp(d, 10)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lp.bottomMargin = dp(d, 6);
        btn.setLayoutParams(lp);
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        return btn;
    }

    private TextView halfButton(Activity activity, String label, float d, boolean rightSide, final Runnable onClick) {
        TextView btn = new TextView(activity);
        btn.setText(label);
        btn.setTextSize(11f);
        btn.setTypeface(null, Typeface.BOLD);
        btn.setGravity(Gravity.CENTER);
        btn.setTextColor(TEXT_PRIMARY);
        btn.setPadding(dp(d, 8), dp(d, 7), dp(d, 8), dp(d, 7));
        btn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        if (rightSide) lp.leftMargin = dp(d, 6);
        lp.bottomMargin = dp(d, 4);
        btn.setLayoutParams(lp);
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        return btn;
    }

    private TextView makeMiniBtn(Activity activity, String text, int color, float d) {
        TextView b = new TextView(activity);
        b.setText(text);
        b.setTextSize(10.5f);
        b.setTypeface(null, Typeface.BOLD);
        b.setTextColor(TEXT_PRIMARY);
        b.setPadding(dp(d, 9), dp(d, 5), dp(d, 9), dp(d, 5));
        b.setBackground(pillBg(color, color, dp(d, 8)));
        return b;
    }

    private static GradientDrawable pillBg(int fill, int stroke, int radiusPx) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fill);
        gd.setStroke(Math.max(1, radiusPx / 12), stroke);
        gd.setCornerRadius(radiusPx);
        return gd;
    }

    private static int dp(float density, int dp) {
        return Math.round(dp * density);
    }

    private static int clamp(int v, int min, int max) {
        return Math.max(min, Math.min(max, v));
    }

    private static double clampDouble(double v, double min, double max) {
        return Math.max(min, Math.min(max, v));
    }

    private static final class ItemEntry {
        final String internalName;
        final String displayName;
        final int currentCount;

        ItemEntry(String internalName, String displayName, int currentCount) {
            this.internalName = internalName;
            this.displayName = displayName;
            this.currentCount = currentCount;
        }
    }
}
