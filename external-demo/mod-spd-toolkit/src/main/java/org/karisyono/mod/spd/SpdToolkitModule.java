/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package org.karisyono.mod.spd;

import android.app.Activity;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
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

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Independent Asa Forge AFMOD for Shattered Pixel Dungeon (GPL-3.0 open-source roguelike).
 *
 * Features:
 * - Activity-scoped floating draggable pill (AF • SPD) with magnetic edge snap & zero SYSTEM_ALERT_WINDOW.
 * - All gameplay mutations execute safely on libGDX's Render Thread via Game.runOnRenderThread(Callback).
 * - Tab 1 (Hero): Live stats, Full Heal HP, Satisfy Hunger, +1 STR, Level Up, +500 Gold, +50 Energy, Auto-Vitality.
 * - Tab 2 (Items): Searchable 13-item Local Item Spawner directly into Hero's backpack (auto-identified).
 * - Tab 3 (Speed & Info): Live Game.timeScale (0.5x - 3.0x), Max Brightness toggle, and Runtime Diagnostics.
 */
public final class SpdToolkitModule implements AsaModuleEntry {
    private static final String OVERLAY_TAG = "asaforge_spd_toolkit_overlay";
    private static final int BG_OBSIDIAN = Color.parseColor("#EC080612");
    private static final int SURFACE_CARD = Color.parseColor("#161227");
    private static final int SURFACE_ELEVATED = Color.parseColor("#211A3A");
    private static final int STROKE_SUBTLE = Color.parseColor("#352A59");
    private static final int VIOLET_PRIMARY = Color.parseColor("#8D38FC");
    private static final int LILAC_SOFT = Color.parseColor("#DDBCFC");
    private static final int TEXT_PRIMARY = Color.parseColor("#F5E9FF");
    private static final int TEXT_SECONDARY = Color.parseColor("#A79BC2");
    private static final int EMERALD_OK = Color.parseColor("#10B981");
    private static final int AMBER_WARN = Color.parseColor("#F59E0B");
    private static final int ROSE_ERR = Color.parseColor("#F43F5E");

    private static final String[][] ITEM_CATALOG = new String[][]{
        {"Potion of Healing", "com.shatteredpixel.shatteredpixeldungeon.items.potions.PotionOfHealing"},
        {"Scroll of Upgrade", "com.shatteredpixel.shatteredpixeldungeon.items.scrolls.ScrollOfUpgrade"},
        {"Scroll of Identify", "com.shatteredpixel.shatteredpixeldungeon.items.scrolls.ScrollOfIdentify"},
        {"Scroll of Magic Mapping", "com.shatteredpixel.shatteredpixeldungeon.items.scrolls.ScrollOfMagicMapping"},
        {"Scroll of Transmutation", "com.shatteredpixel.shatteredpixeldungeon.items.scrolls.ScrollOfTransmutation"},
        {"Potion of Strength", "com.shatteredpixel.shatteredpixeldungeon.items.potions.PotionOfStrength"},
        {"Potion of Experience", "com.shatteredpixel.shatteredpixeldungeon.items.potions.PotionOfExperience"},
        {"Ration of Food", "com.shatteredpixel.shatteredpixeldungeon.items.food.Food"},
        {"Pasty", "com.shatteredpixel.shatteredpixeldungeon.items.food.Pasty"},
        {"Meat Pie", "com.shatteredpixel.shatteredpixeldungeon.items.food.MeatPie"},
        {"Ankh", "com.shatteredpixel.shatteredpixeldungeon.items.Ankh"},
        {"Torch", "com.shatteredpixel.shatteredpixeldungeon.items.Torch"},
        {"Arcane Stylus", "com.shatteredpixel.shatteredpixeldungeon.items.Stylus"}
    };

    private volatile AsaBridgeContext bridgeCtx;
    private volatile boolean expanded = false;
    private volatile int activeTab = 0; // 0=Hero, 1=Items, 2=Speed/Info
    private final AtomicInteger dispatchedOps = new AtomicInteger(0);

    @Override
    public void onModuleInit(AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        ctx.logInfo("SpdToolkitModule initialized (api=v" + ctx.getAsaApiVersion() + ", pkg=" + ctx.getTargetPackageName() + ")");
    }

    @Override
    public void onActivityCreated(final Activity activity, final AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        attachOverlayPost(activity, ctx);
    }

    @Override
    public void onActivityResumed(final Activity activity, final AsaBridgeContext ctx) {
        this.bridgeCtx = ctx;
        attachOverlayPost(activity, ctx);
        AsaModulePreferences prefs = ctx.getPreferences();
        if (prefs != null && prefs.getBoolean("auto_vitality", false)) {
            runOnSpdRenderThread(activity, new Runnable() {
                @Override
                public void run() {
                    applyFullHealAndHungerQuiet(activity.getClassLoader());
                }
            }, null);
        }
        if (prefs != null && prefs.contains("game_speed")) {
            final float savedSpeed = (float) prefs.getDouble("game_speed", 1.0);
            if (Math.abs(savedSpeed - 1.0f) > 0.01f) {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        setSpdTimeScale(activity.getClassLoader(), savedSpeed);
                    }
                }, null);
            }
        }
    }

    @Override
    public String getDiagnosticSummary() {
        return "SPD Toolkit Ready | ops=" + dispatchedOps.get() + " | renderThreadBridge=true";
    }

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

            // 1. Draggable Floating Pill (AF • SPD)
            final TextView pill = new TextView(activity);
            pill.setText("AF • SPD");
            pill.setTextSize(11.5f);
            pill.setTypeface(null, Typeface.BOLD);
            pill.setTextColor(TEXT_PRIMARY);
            pill.setGravity(Gravity.CENTER);
            pill.setPadding(dp(d, 13), dp(d, 8), dp(d, 13), dp(d, 8));
            pill.setBackground(pillBg(Color.parseColor("#E61A1230"), VIOLET_PRIMARY, dp(d, 22)));
            final FrameLayout.LayoutParams pillLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.START
            );
            int defLeft = Math.max(dp(d, 12), dm.widthPixels - dp(d, 108));
            int defTop = dp(d, 56);
            if (prefs != null && prefs.contains("pill_x") && prefs.contains("pill_y")) {
                pillLp.leftMargin = clamp((int) prefs.getDouble("pill_x", defLeft), dp(d, 8), Math.max(dp(d, 8), dm.widthPixels - dp(d, 88)));
                pillLp.topMargin = clamp((int) prefs.getDouble("pill_y", defTop), dp(d, 24), Math.max(dp(d, 24), dm.heightPixels - dp(d, 64)));
            } else {
                pillLp.leftMargin = defLeft;
                pillLp.topMargin = defTop;
            }
            pill.setLayoutParams(pillLp);

            // 2. Responsive Mod Panel
            final boolean isLandscape = dm.widthPixels > dm.heightPixels;
            int panelW = isLandscape ? Math.min(dp(d, 460), (int) (dm.widthPixels * 0.78f)) : Math.min(dp(d, 340), (int) (dm.widthPixels * 0.90f));
            int panelH = isLandscape ? Math.min(dp(d, 310), (int) (dm.heightPixels * 0.86f)) : Math.min(dp(d, 480), (int) (dm.heightPixels * 0.76f));

            final LinearLayout panel = new LinearLayout(activity);
            panel.setOrientation(LinearLayout.VERTICAL);
            panel.setBackground(pillBg(BG_OBSIDIAN, STROKE_SUBTLE, dp(d, 16)));
            panel.setPadding(dp(d, 12), dp(d, 10), dp(d, 12), dp(d, 10));
            panel.setLayoutParams(new FrameLayout.LayoutParams(panelW, panelH, Gravity.CENTER));
            panel.setVisibility(expanded ? View.VISIBLE : View.GONE);
            pill.setVisibility(expanded ? View.GONE : View.VISIBLE);

            // Panel Header
            LinearLayout hdr = new LinearLayout(activity);
            hdr.setOrientation(LinearLayout.HORIZONTAL);
            hdr.setGravity(Gravity.CENTER_VERTICAL);
            hdr.setPadding(dp(d, 2), 0, dp(d, 2), dp(d, 6));

            TextView title = new TextView(activity);
            title.setText("ASA FORGE • SHATTERED PD");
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
                }
            });
            hdr.addView(minBtn);
            panel.addView(hdr);

            // Live Status Line
            final TextView statusLine = new TextView(activity);
            statusLine.setText("Ready • Render-Thread Safe • 0 overlay permission");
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

            // Tab Bar: Hero | Items | Speed & Info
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

            final String[] tabTitles = new String[]{"Hero", "Items (13)", "Speed & Info"};
            final Runnable[] renderRef = new Runnable[1];
            renderRef[0] = new Runnable() {
                @Override
                public void run() {
                    tabBar.removeAllViews();
                    for (int i = 0; i < tabTitles.length; i++) {
                        final int idx = i;
                        TextView tabBtn = new TextView(activity);
                        tabBtn.setText(tabTitles[i]);
                        tabBtn.setTextSize(11f);
                        tabBtn.setTypeface(null, Typeface.BOLD);
                        tabBtn.setGravity(Gravity.CENTER);
                        tabBtn.setTextColor(idx == activeTab ? TEXT_PRIMARY : TEXT_SECONDARY);
                        tabBtn.setPadding(dp(d, 8), dp(d, 6), dp(d, 8), dp(d, 6));
                        tabBtn.setBackground(pillBg(
                            idx == activeTab ? VIOLET_PRIMARY : SURFACE_CARD,
                            idx == activeTab ? VIOLET_PRIMARY : STROKE_SUBTLE,
                            dp(d, 10)
                        ));
                        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                        if (i > 0) lp.leftMargin = dp(d, 6);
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
                        renderHeroTab(activity, ctx, body, statusLine, d);
                    } else if (activeTab == 1) {
                        renderItemsTab(activity, body, statusLine, d);
                    } else {
                        renderSpeedAndInfoTab(activity, ctx, body, statusLine, d);
                    }
                }
            };
            renderRef[0].run();

            // Drag & Tap Handler with Magnetic Edge Snap on Pill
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
                                int maxY = Math.max(dp(d, 24), dm.heightPixels - v.getHeight() - dp(d, 24));
                                pillLp.leftMargin = clamp(startLeft + dx, dp(d, 8), maxX);
                                pillLp.topMargin = clamp(startTop + dy, dp(d, 24), maxY);
                                v.setLayoutParams(pillLp);
                            }
                            return true;
                        case MotionEvent.ACTION_UP:
                            if (!dragging) {
                                expanded = true;
                                pill.setVisibility(View.GONE);
                                panel.setVisibility(View.VISIBLE);
                                renderRef[0].run();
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
            ctx.logError("Failed to attach SPD overlay", t);
        }
    }

    // ==================== TAB 1: HERO VITALITY & RESOURCES ====================
    private void renderHeroTab(
        final Activity activity,
        final AsaBridgeContext ctx,
        LinearLayout body,
        final TextView statusLine,
        float d
    ) {
        final AsaModulePreferences prefs = ctx.getPreferences();

        // Live Hero Telemetry Box
        LinearLayout statCard = makeCard(activity, d);
        final TextView statTv = new TextView(activity);
        statTv.setText(readHeroLiveStats(activity.getClassLoader()));
        statTv.setTextSize(11f);
        statTv.setTextColor(TEXT_PRIMARY);
        statCard.addView(statTv);
        body.addView(statCard);

        // Quick Action Buttons
        LinearLayout actCard = makeCard(activity, d);
        actCard.addView(actionButton(activity, "Full Heal HP & Satisfy Hunger", VIOLET_PRIMARY, d, new Runnable() {
            @Override
            public void run() {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = applyFullHealAndHunger(activity.getClassLoader());
                        postStatus(activity, statusLine, statTv, msg);
                    }
                }, statusLine);
            }
        }));

        LinearLayout row1 = new LinearLayout(activity);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(halfButton(activity, "+500 Gold", d, false, new Runnable() {
            @Override
            public void run() {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = addDungeonIntField(activity.getClassLoader(), "gold", 500, "Gold");
                        postStatus(activity, statusLine, statTv, msg);
                    }
                }, statusLine);
            }
        }));
        row1.addView(halfButton(activity, "+50 Energy", d, true, new Runnable() {
            @Override
            public void run() {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = addDungeonIntField(activity.getClassLoader(), "energy", 50, "Alchemical Energy");
                        postStatus(activity, statusLine, statTv, msg);
                    }
                }, statusLine);
            }
        }));
        actCard.addView(row1);

        LinearLayout row2 = new LinearLayout(activity);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.addView(halfButton(activity, "+1 Strength", d, false, new Runnable() {
            @Override
            public void run() {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = addHeroStrength(activity.getClassLoader(), 1);
                        postStatus(activity, statusLine, statTv, msg);
                    }
                }, statusLine);
            }
        }));
        row2.addView(halfButton(activity, "Level Up (+EXP)", d, true, new Runnable() {
            @Override
            public void run() {
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = grantHeroLevelUp(activity.getClassLoader());
                        postStatus(activity, statusLine, statTv, msg);
                    }
                }, statusLine);
            }
        }));
        actCard.addView(row2);

        // Auto-Vitality Persisted Toggle
        LinearLayout toggleRow = new LinearLayout(activity);
        toggleRow.setOrientation(LinearLayout.HORIZONTAL);
        toggleRow.setGravity(Gravity.CENTER_VERTICAL);
        toggleRow.setPadding(0, dp(d, 6), 0, dp(d, 2));
        TextView tLbl = new TextView(activity);
        tLbl.setText("Auto-Heal & Full Hunger on Resume");
        tLbl.setTextSize(11.5f);
        tLbl.setTextColor(TEXT_PRIMARY);
        tLbl.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(activity);
        boolean autoVit = prefs != null && prefs.getBoolean("auto_vitality", false);
        sw.setChecked(autoVit);
        sw.setThumbTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        sw.setTrackTintList(ColorStateList.valueOf(SURFACE_ELEVATED));
        sw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                if (prefs != null) prefs.putBoolean("auto_vitality", isChecked);
                statusLine.setTextColor(EMERALD_OK);
                statusLine.setText("Auto-Vitality " + (isChecked ? "enabled (saved)" : "disabled"));
            }
        });
        toggleRow.addView(tLbl);
        toggleRow.addView(sw);
        actCard.addView(toggleRow);

        body.addView(actCard);
    }

    // ==================== TAB 2: SEARCHABLE ITEM SPAWNER ====================
    private void renderItemsTab(
        final Activity activity,
        LinearLayout body,
        final TextView statusLine,
        final float d
    ) {
        LinearLayout card = makeCard(activity, d);

        final EditText search = new EditText(activity);
        search.setHint("Search 13 items (e.g. upgrade, healing, food)...");
        search.setHintTextColor(TEXT_SECONDARY);
        search.setTextColor(TEXT_PRIMARY);
        search.setTextSize(12f);
        search.setSingleLine(true);
        search.setPadding(dp(d, 10), dp(d, 7), dp(d, 10), dp(d, 7));
        search.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        slp.bottomMargin = dp(d, 8);
        search.setLayoutParams(slp);
        card.addView(search);

        final LinearLayout listBox = new LinearLayout(activity);
        listBox.setOrientation(LinearLayout.VERTICAL);
        card.addView(listBox);

        final Runnable populate = new Runnable() {
            @Override
            public void run() {
                listBox.removeAllViews();
                String q = search.getText().toString().trim().toLowerCase(Locale.US);
                for (final String[] entry : ITEM_CATALOG) {
                    final String itemLabel = entry[0];
                    final String className = entry[1];
                    if (!q.isEmpty() && !itemLabel.toLowerCase(Locale.US).contains(q)) continue;

                    LinearLayout row = new LinearLayout(activity);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(dp(d, 8), dp(d, 6), dp(d, 8), dp(d, 6));
                    row.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 8)));
                    LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
                    );
                    rlp.bottomMargin = dp(d, 5);
                    row.setLayoutParams(rlp);

                    TextView nameTv = new TextView(activity);
                    nameTv.setText(itemLabel);
                    nameTv.setTextSize(11.5f);
                    nameTv.setTextColor(TEXT_PRIMARY);
                    nameTv.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                    row.addView(nameTv);

                    TextView spawnBtn = new TextView(activity);
                    spawnBtn.setText("+ Spawn");
                    spawnBtn.setTextSize(10.5f);
                    spawnBtn.setTypeface(null, Typeface.BOLD);
                    spawnBtn.setTextColor(TEXT_PRIMARY);
                    spawnBtn.setPadding(dp(d, 10), dp(d, 5), dp(d, 10), dp(d, 5));
                    spawnBtn.setBackground(pillBg(VIOLET_PRIMARY, VIOLET_PRIMARY, dp(d, 8)));
                    spawnBtn.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            runOnSpdRenderThread(activity, new Runnable() {
                                @Override
                                public void run() {
                                    String msg = spawnSpdItem(activity.getClassLoader(), className, itemLabel);
                                    postStatus(activity, statusLine, null, msg);
                                }
                            }, statusLine);
                        }
                    });
                    row.addView(spawnBtn);
                    listBox.addView(row);
                }
            }
        };
        populate.run();
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { populate.run(); }
            @Override public void afterTextChanged(Editable s) {}
        });

        body.addView(card);
    }

    // ==================== TAB 3: GAMEPLAY SPEED & DIAGNOSTICS ====================
    private void renderSpeedAndInfoTab(
        final Activity activity,
        final AsaBridgeContext ctx,
        LinearLayout body,
        final TextView statusLine,
        float d
    ) {
        final AsaModulePreferences prefs = ctx.getPreferences();

        LinearLayout speedCard = makeCard(activity, d);
        double savedSpeed = prefs != null ? prefs.getDouble("game_speed", 1.0) : 1.0;
        final TextView spLbl = new TextView(activity);
        spLbl.setText(String.format(Locale.US, "Game Speed (Game.timeScale): %.2fx", savedSpeed));
        spLbl.setTextSize(11.5f);
        spLbl.setTypeface(null, Typeface.BOLD);
        spLbl.setTextColor(TEXT_PRIMARY);
        speedCard.addView(spLbl);

        SeekBar sb = new SeekBar(activity);
        sb.setMax(10); // 0.5x to 3.0x in 0.25x steps
        sb.setProgress(clamp((int) Math.round((savedSpeed - 0.5) / 0.25), 0, 10));
        sb.setProgressTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        sb.setThumbTintList(ColorStateList.valueOf(LILAC_SOFT));
        sb.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override
            public void onProgressChanged(SeekBar seekBar, int progress, boolean fromUser) {
                double val = 0.5 + progress * 0.25;
                spLbl.setText(String.format(Locale.US, "Game Speed (Game.timeScale): %.2fx", val));
            }
            @Override public void onStartTrackingTouch(SeekBar seekBar) {}
            @Override
            public void onStopTrackingTouch(SeekBar seekBar) {
                final float val = (float) (0.5 + seekBar.getProgress() * 0.25);
                if (prefs != null) prefs.putDouble("game_speed", val);
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = setSpdTimeScale(activity.getClassLoader(), val);
                        postStatus(activity, statusLine, null, msg);
                    }
                }, statusLine);
            }
        });
        speedCard.addView(sb);

        // Brightness Toggle
        LinearLayout brRow = new LinearLayout(activity);
        brRow.setOrientation(LinearLayout.HORIZONTAL);
        brRow.setGravity(Gravity.CENTER_VERTICAL);
        brRow.setPadding(0, dp(d, 8), 0, dp(d, 2));
        TextView brLbl = new TextView(activity);
        brLbl.setText("Max Dungeon Brightness");
        brLbl.setTextSize(11.5f);
        brLbl.setTextColor(TEXT_PRIMARY);
        brLbl.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch brSw = new Switch(activity);
        brSw.setChecked(prefs != null && prefs.getBoolean("max_brightness", false));
        brSw.setThumbTintList(ColorStateList.valueOf(VIOLET_PRIMARY));
        brSw.setTrackTintList(ColorStateList.valueOf(SURFACE_ELEVATED));
        brSw.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, final boolean isChecked) {
                if (prefs != null) prefs.putBoolean("max_brightness", isChecked);
                runOnSpdRenderThread(activity, new Runnable() {
                    @Override
                    public void run() {
                        String msg = setSpdBrightness(activity.getClassLoader(), isChecked ? 2 : 0);
                        postStatus(activity, statusLine, null, msg);
                    }
                }, statusLine);
            }
        });
        brRow.addView(brLbl);
        brRow.addView(brSw);
        speedCard.addView(brRow);
        body.addView(speedCard);

        // Diagnostics Card
        LinearLayout infoCard = makeCard(activity, d);
        TextView infoTv = new TextView(activity);
        infoTv.setText(
            "Asa Forge Runtime Diagnostics\n" +
            "• Module: " + ctx.getModuleId() + " v" + ctx.getModuleVersion() + "\n" +
            "• API Negotiated: v" + ctx.getAsaApiVersion() + " | SafeMode: " + ctx.isSafeModeActive() + "\n" +
            "• Host Target: " + ctx.getTargetPackageName() + "\n" +
            "• Dispatched Render Ops: " + dispatchedOps.get() + "\n" +
            "• License: Clean-Room MPL-2.0 for GPL-3.0 Shattered PD"
        );
        infoTv.setTextSize(10.5f);
        infoTv.setTextColor(TEXT_SECONDARY);
        infoCard.addView(infoTv);
        body.addView(infoCard);
    }

    // ==================== SHATTERED PIXEL DUNGEON REFLECTION BRIDGE ====================
    private void runOnSpdRenderThread(final Activity activity, final Runnable action, final TextView statusLine) {
        try {
            ClassLoader cl = activity.getClassLoader();
            Class<?> gameCls = cl.loadClass("com.watabou.noosa.Game");
            Class<?> cbCls = cl.loadClass("com.watabou.utils.Callback");
            Method runOnRender = gameCls.getMethod("runOnRenderThread", cbCls);
            Object proxyCb = Proxy.newProxyInstance(cl, new Class<?>[]{cbCls}, new InvocationHandler() {
                @Override
                public Object invoke(Object proxy, Method method, Object[] args) {
                    if ("call".equals(method.getName())) {
                        dispatchedOps.incrementAndGet();
                        action.run();
                    }
                    return null;
                }
            });
            runOnRender.invoke(null, proxyCb);
        } catch (Throwable t) {
            // Fallback directly if Game.runOnRenderThread unavailable
            if (statusLine != null) {
                activity.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        statusLine.setTextColor(ROSE_ERR);
                        statusLine.setText("Bridge error: " + t.getClass().getSimpleName());
                    }
                });
            }
        }
    }

    private String readHeroLiveStats(ClassLoader cl) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            Object hero = dungeonCls.getField("hero").get(null);
            if (hero == null) {
                return "No active dungeon run — start or load a run to use Hero & Item tools.";
            }
            int hp = hero.getClass().getField("HP").getInt(hero);
            int ht = hero.getClass().getField("HT").getInt(hero);
            int str = hero.getClass().getField("STR").getInt(hero);
            int depth = dungeonCls.getField("depth").getInt(null);
            int gold = dungeonCls.getField("gold").getInt(null);
            int energy = dungeonCls.getField("energy").getInt(null);
            return String.format(
                Locale.US,
                "Depth %d  |  HP: %d/%d  |  STR: %d\nGold: %d  |  Alchemical Energy: %d",
                depth, hp, ht, str, gold, energy
            );
        } catch (Throwable t) {
            return "Waiting for dungeon session...";
        }
    }

    private void applyFullHealAndHungerQuiet(ClassLoader cl) {
        try {
            applyFullHealAndHunger(cl);
        } catch (Throwable ignored) {}
    }

    private String applyFullHealAndHunger(ClassLoader cl) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            Object hero = dungeonCls.getField("hero").get(null);
            if (hero == null) return "WARN: Enter a dungeon run first!";
            Field hpF = hero.getClass().getField("HP");
            int ht = hero.getClass().getField("HT").getInt(hero);
            hpF.setInt(hero, ht);

            Class<?> hungerCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.actors.buffs.Hunger");
            Method buffM = hero.getClass().getMethod("buff", Class.class);
            Object hunger = buffM.invoke(hero, hungerCls);
            if (hunger != null) {
                hungerCls.getMethod("satisfy", float.class).invoke(hunger, 450f);
            }
            glogPositive(cl, "Asa Forge: HP restored (%d/%d) & Hunger satisfied!", ht, ht);
            return "OK: HP " + ht + "/" + ht + " & Hunger full!";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    private String addDungeonIntField(ClassLoader cl, String fieldName, int delta, String label) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            if (dungeonCls.getField("hero").get(null) == null) return "WARN: Enter a dungeon run first!";
            Field f = dungeonCls.getField(fieldName);
            int next = f.getInt(null) + delta;
            f.setInt(null, next);
            glogPositive(cl, "Asa Forge: +%d %s (total %d)", delta, label, next);
            return "OK: +" + delta + " " + label + " (total " + next + ")";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String addHeroStrength(ClassLoader cl, int delta) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            Object hero = dungeonCls.getField("hero").get(null);
            if (hero == null) return "WARN: Enter a dungeon run first!";
            Field strF = hero.getClass().getField("STR");
            int next = strF.getInt(hero) + delta;
            strF.setInt(hero, next);
            glogPositive(cl, "Asa Forge: Strength increased to %d!", next);
            return "OK: Hero STR is now " + next;
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String grantHeroLevelUp(ClassLoader cl) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            Object hero = dungeonCls.getField("hero").get(null);
            if (hero == null) return "WARN: Enter a dungeon run first!";
            int needExp = (Integer) hero.getClass().getMethod("maxExp").invoke(hero);
            hero.getClass().getMethod("earnExp", int.class, Class.class).invoke(hero, needExp, hero.getClass());
            glogPositive(cl, "Asa Forge: Earned %d EXP!", needExp);
            return "OK: Granted +" + needExp + " EXP (Level Up!)";
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String spawnSpdItem(ClassLoader cl, String className, String label) {
        try {
            Class<?> dungeonCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.Dungeon");
            Object hero = dungeonCls.getField("hero").get(null);
            if (hero == null) return "WARN: Enter a dungeon run first!";
            Class<?> itemCls = cl.loadClass(className);
            Object item = itemCls.getDeclaredConstructor().newInstance();
            try {
                itemCls.getMethod("identify").invoke(item);
            } catch (Throwable ignored) {}
            boolean collected = (Boolean) itemCls.getMethod("collect").invoke(item);
            if (collected) {
                glogPositive(cl, "Asa Forge: Spawned %s into backpack!", label);
                return "OK: Spawned " + label + " into backpack!";
            } else {
                return "WARN: Backpack full — free 1 slot and try again.";
            }
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }

    private String setSpdTimeScale(ClassLoader cl, float scale) {
        try {
            Class<?> gameCls = cl.loadClass("com.watabou.noosa.Game");
            gameCls.getField("timeScale").setFloat(null, scale);
            return String.format(Locale.US, "OK: Game.timeScale = %.2fx", scale);
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private String setSpdBrightness(ClassLoader cl, int level) {
        try {
            Class<?> setCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.SPDSettings");
            setCls.getMethod("brightness", int.class).invoke(null, level);
            return "OK: Dungeon brightness set to " + level;
        } catch (Throwable t) {
            return "ERR: " + t.getClass().getSimpleName();
        }
    }

    private void glogPositive(ClassLoader cl, String fmt, Object... args) {
        try {
            Class<?> glogCls = cl.loadClass("com.shatteredpixel.shatteredpixeldungeon.utils.GLog");
            glogCls.getMethod("p", String.class, Object[].class).invoke(null, fmt, args);
        } catch (Throwable ignored) {}
    }

    private void postStatus(final Activity activity, final TextView statusLine, final TextView statTv, final String msg) {
        final String updatedStats = (statTv != null) ? readHeroLiveStats(activity.getClassLoader()) : null;
        activity.runOnUiThread(new Runnable() {
            @Override
            public void run() {
                statusLine.setTextColor(msg.startsWith("OK") ? EMERALD_OK : (msg.startsWith("WARN") ? AMBER_WARN : ROSE_ERR));
                statusLine.setText(msg);
                if (statTv != null && updatedStats != null) statTv.setText(updatedStats);
            }
        });
    }

    // ==================== UI HELPERS ====================
    private LinearLayout makeCard(Activity a, float d) {
        LinearLayout card = new LinearLayout(a);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(d, 10), dp(d, 9), dp(d, 10), dp(d, 9));
        card.setBackground(pillBg(SURFACE_CARD, STROKE_SUBTLE, dp(d, 12)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT
        );
        lp.bottomMargin = dp(d, 8);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView actionButton(Activity a, String label, int bg, float d, final Runnable onClick) {
        TextView btn = new TextView(a);
        btn.setText(label);
        btn.setTextSize(11.5f);
        btn.setTypeface(null, Typeface.BOLD);
        btn.setTextColor(TEXT_PRIMARY);
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(d, 10), dp(d, 8), dp(d, 10), dp(d, 8));
        btn.setBackground(pillBg(bg, bg, dp(d, 10)));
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

    private TextView halfButton(Activity a, String label, float d, boolean addLeftMargin, final Runnable onClick) {
        TextView btn = new TextView(a);
        btn.setText(label);
        btn.setTextSize(11f);
        btn.setTypeface(null, Typeface.BOLD);
        btn.setTextColor(LILAC_SOFT);
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(d, 8), dp(d, 7), dp(d, 8), dp(d, 7));
        btn.setBackground(pillBg(SURFACE_ELEVATED, STROKE_SUBTLE, dp(d, 10)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.bottomMargin = dp(d, 6);
        if (addLeftMargin) lp.leftMargin = dp(d, 6);
        btn.setLayoutParams(lp);
        btn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { onClick.run(); }
        });
        return btn;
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
