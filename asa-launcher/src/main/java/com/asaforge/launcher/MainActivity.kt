/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import android.widget.Toast
import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.SignedTargetPack
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetEvaluationReport
import com.asaforge.guard.policy.TargetProfile
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.launcher.security.KeystorePassphraseVault
import com.asaforge.launcher.ui.AsaLoadingOverlay
import com.asaforge.launcher.ui.AsaSplashOverlay
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.model.ModuleLifecycleState
import com.asaforge.module.registry.ModuleProfileStore
import com.asaforge.module.registry.ModuleRegistryStore
import com.asaforge.module.registry.RegisteredModuleRecord
import com.asaforge.module.vault.ApkRollbackManager
import com.asaforge.module.vault.InstallHistoryStore
import com.asaforge.module.vault.RollbackSnapshotMeta
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors

class MainActivity : Activity() {
    companion object {
        private const val TAG = "AsaForge_Launcher"
        private const val APP_VERSION = "2.0.0"
        private const val REQ_IMPORT_AFMOD = 4001
        private const val REQ_EXPORT_AFMOD = 4002
        private const val REQ_EXPORT_DIAG = 4003
        private const val REQ_IMPORT_TARGET_DESC = 4004
        private const val REQ_INSPECT_EXTERNAL_APK = 4005
        private const val REQ_IMPORT_OFFLINE_BASELINE = 4006

        private fun iconResForProfile(profile: TargetProfile): Int = when {
            profile.supportsLuaHost -> R.drawable.ic_spark_forge
            profile.isMultiSplit -> R.drawable.ic_layers
            else -> R.drawable.ic_smartphone
        }

        private val BG_OBSIDIAN = Color.parseColor("#06050D")
        private val SURFACE_CARD = Color.parseColor("#110E1D")
        private val SURFACE_ELEVATED = Color.parseColor("#1A152C")
        private val SURFACE_ACTIVE = Color.parseColor("#231742")
        private val STROKE_SUBTLE = Color.parseColor("#282042")
        private val VIOLET_PRIMARY = Color.parseColor("#8D38FC")
        private val VIOLET_GLOW = Color.parseColor("#A855F7")
        private val LILAC_SOFT = Color.parseColor("#DDBCFC")
        private val TEXT_PRIMARY = Color.parseColor("#F5E9FF")
        private val TEXT_SECONDARY = Color.parseColor("#A296BC")
        private val TEXT_MUTED = Color.parseColor("#6F6589")
        private val EMERALD_OK = Color.parseColor("#10B981")
        private val EMERALD_BG = Color.parseColor("#142E25")
        private val AMBER_WARN = Color.parseColor("#F59E0B")
        private val AMBER_BG = Color.parseColor("#2E2312")
        private val ROSE_DANGER = Color.parseColor("#F43F5E")
        private val ROSE_BG = Color.parseColor("#2F141D")
        private val CYAN_INFO = Color.parseColor("#22D3EE")
    }

    private enum class NavTab(val label: String, val iconRes: Int) {
        APPS("Aplikasi", R.drawable.ic_nav_apps),
        MODULES("Modul", R.drawable.ic_nav_modules),
        HISTORY("Riwayat", R.drawable.ic_nav_history),
        DIAGNOSTICS("Info", R.drawable.ic_nav_diagnostics)
    }

    private data class NavTabViews(val container: LinearLayout, val icon: ImageView, val label: TextView)

    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var signingManager: SigningManager
    private lateinit var trustStore: PublisherTrustStore
    private lateinit var targetRegistryStore: TargetRegistryStore
    private lateinit var registryStore: ModuleRegistryStore
    private lateinit var profileStore: ModuleProfileStore
    private lateinit var historyStore: InstallHistoryStore
    private lateinit var rollbackManager: ApkRollbackManager
    private lateinit var baselineVaultRoot: File

    private lateinit var rootFrame: FrameLayout
    private lateinit var loadingOverlay: AsaLoadingOverlay
    private lateinit var statusBannerBox: LinearLayout
    private lateinit var statusBannerIcon: ImageView
    private lateinit var statusBannerText: TextView
    private lateinit var tabContentContainer: LinearLayout
    private lateinit var navTabViews: Map<NavTab, NavTabViews>

    private var activeTab: NavTab = NavTab.APPS
    private var selectedTargetPkg: String = TargetAuthorizationPolicy.SANDBOX_BASIC_PACKAGE
    private var moduleSearchQuery: String = ""
    private var moduleFilterKey: String = "ALL"
    private var deployedVersionsByPkg: MutableMap<String, Map<String, Int>> = mutableMapOf()
    private var lastInspectionByPkg: MutableMap<String, ApkInspectionReport?> = mutableMapOf()
    private var lastEvaluatedTargetReport: TargetEvaluationReport? = null
    private var lastEvaluatedTargetLabel: String? = null
    private var launcherApkSha: String = "..."
    private var localTargetSignerSha: String = "..."
    private var showRawConsoleLog: Boolean = false
    private val diagBuffer = StringBuilder("Asa Forge v$APP_VERSION initialized (Offline • Official Release Key).\n")

    @Volatile
    private var pendingExportRecord: RegisteredModuleRecord? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        baselineVaultRoot = File(filesDir, "baselines")
        trustStore = PublisherTrustStore(File(filesDir, "trust/user_pinned_publishers.txt"))
        targetRegistryStore = TargetRegistryStore(File(filesDir, "targets"), includeBuiltins = true)
        registryStore = ModuleRegistryStore(File(filesDir, "registry"), trustStore)
        profileStore = ModuleProfileStore(File(filesDir, "profiles/module_profiles.json"))
        historyStore = InstallHistoryStore(File(filesDir, "history/install_history.json"))
        rollbackManager = ApkRollbackManager(File(filesDir, "rollback"))

        val vault = KeystorePassphraseVault.loadOrCreatePassphrase(
            File(filesDir, "keystore/passphrase.enc")
        )
        signingManager = SigningManager(
            keystoreFile = File(filesDir, "keystore/asaforge_local.p12"),
            storePassword = vault.passphrase,
            keyAlias = "asaforge_local_signer"
        )

        InstallResultReceiver.onStatusMessage = { msg ->
            runOnUiThread {
                logLine(msg)
                when {
                    msg.contains("INSTALL_SUCCESS") -> {
                        loadingOverlay.dismiss()
                        showBanner("Aplikasi berhasil dipasang!", EMERALD_OK, R.drawable.ic_check_circle)
                        toast("Pemasangan berhasil!")
                        executor.execute {
                            savedOutputDirFor(selectedTargetPkg).deleteRecursively()
                            historyStore.append(
                                action = "INSTALL_SESSION",
                                targetPackage = selectedTargetPkg,
                                summary = "Pemasangan ${targetShortName(selectedTargetPkg)} selesai"
                            )
                            refreshAllInspections()
                        }
                    }
                    msg.contains("Waiting for user confirmation") -> {
                        loadingOverlay.dismiss()
                        showBanner("Konfirmasi pemasangan pada pop-up sistem Android...", CYAN_INFO, R.drawable.ic_download)
                    }
                    msg.contains("INSTALL_FAILED") -> {
                        loadingOverlay.dismiss()
                        val friendly = if (msg.contains("UPDATE_INCOMPATIBLE")) {
                            "Tanda tangan berbeda — hapus versi lama dulu lalu pasang kembali."
                        } else if (msg.contains("ABORTED")) {
                            "Pemasangan dibatalkan oleh pengguna."
                        } else {
                            "Pemasangan gagal. Cek tab Info untuk detail."
                        }
                        showBanner(friendly, ROSE_DANGER, R.drawable.ic_info)
                        toast(friendly)
                    }
                }
            }
        }

        rootFrame = FrameLayout(this).apply { setBackgroundColor(BG_OBSIDIAN) }
        loadingOverlay = AsaLoadingOverlay(this, rootFrame)

        val mainShell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(BG_OBSIDIAN)
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        // Sleek Minimalist Top App Bar
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), dp(14), dp(18), dp(12))
            setBackgroundColor(BG_OBSIDIAN)
        }
        headerRow.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_asa_forge_mark)
            layoutParams = LinearLayout.LayoutParams(dp(44), dp(28)).apply { marginEnd = dp(10) }
            setOnClickListener { AsaSplashOverlay.attachAndPlay(this@MainActivity, rootFrame) }
        })
        val wmCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        wmCol.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_asa_forge_wordmark)
            scaleType = ImageView.ScaleType.FIT_START
            layoutParams = LinearLayout.LayoutParams(dp(142), dp(17))
        })
        wmCol.addView(TextView(this).apply {
            text = "Beyond the original.  •  v$APP_VERSION"
            textSize = 10.5f
            setTextColor(TEXT_SECONDARY)
            setPadding(0, dp(2), 0, 0)
        })
        headerRow.addView(wmCol)

        // Subtle Refresh Icon Button in Header
        headerRow.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER
            background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 12)
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
            addView(tintedIcon(R.drawable.ic_refresh, LILAC_SOFT, 18))
            setOnClickListener {
                refreshAllInspections()
                toast("Status aplikasi diperbarui")
            }
        })
        mainShell.addView(headerRow)

        // Live Dismissible Status Banner (visible across all tabs whenever an action runs)
        statusBannerIcon = tintedIcon(R.drawable.ic_check_circle, EMERALD_OK, 17).apply {
            layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(9) }
        }
        statusBannerText = TextView(this).apply {
            textSize = 12f
            setTextColor(TEXT_PRIMARY)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        statusBannerBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(14), dp(10), dp(14), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                marginStart = dp(16)
                marginEnd = dp(16)
                bottomMargin = dp(8)
            }
            visibility = View.GONE
            addView(statusBannerIcon)
            addView(statusBannerText)
            setOnClickListener { visibility = View.GONE }
        }
        mainShell.addView(statusBannerBox)

        // Scrollable Content Area
        tabContentContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(4), dp(16), dp(24))
        }
        val scroll = ScrollView(this).apply {
            isVerticalScrollBarEnabled = false
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                0,
                1f
            )
            addView(tabContentContainer)
        }
        mainShell.addView(scroll)

        // Sleek Modern Bottom Navigation Dock with Lucide-Style Icons
        val navDivider = View(this).apply {
            setBackgroundColor(STROKE_SUBTLE)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        }
        mainShell.addView(navDivider)

        val navBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(SURFACE_CARD)
            setPadding(dp(10), dp(8), dp(10), dp(10))
        }
        val tabViewsMap = LinkedHashMap<NavTab, NavTabViews>()
        for (tab in NavTab.values()) {
            val iconIv = tintedIcon(tab.iconRes, TEXT_MUTED, 20)
            val labelTv = TextView(this).apply {
                text = tab.label
                textSize = 10.5f
                setTypeface(null, Typeface.BOLD)
                setPadding(0, dp(4), 0, 0)
            }
            val itemBox = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(6), dp(7), dp(6), dp(7))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginStart = dp(3)
                    marginEnd = dp(3)
                }
                addView(iconIv)
                addView(labelTv)
                setOnClickListener {
                    activeTab = tab
                    renderActiveTab()
                }
            }
            tabViewsMap[tab] = NavTabViews(itemBox, iconIv, labelTv)
            navBar.addView(itemBox)
        }
        navTabViews = tabViewsMap
        mainShell.addView(navBar)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            mainShell.setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }

        rootFrame.addView(mainShell)
        setContentView(rootFrame)
        AsaSplashOverlay.attachAndPlay(this, rootFrame)

        executor.execute {
            localTargetSignerSha = signingManager.ensureKeystoreReady()
            val selfReport = runCatching {
                InstalledPackageHelper.findInstalledSplitSet(this, packageName)
                    ?.let { ApkInspector.inspectSplitSet(it) }
            }.getOrNull()
            launcherApkSha = selfReport?.splits?.firstOrNull()?.sha256 ?: "n/a"
            refreshAllInspections()
        }
        renderActiveTab()
    }

    override fun onResume() {
        super.onResume()
        refreshAllInspections()
    }

    override fun onDestroy() {
        InstallResultReceiver.onStatusMessage = null
        loadingOverlay.dismiss()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun savedOutputDirFor(pkg: String): File = File(filesDir, "patched_outputs/$pkg")
    private fun authorizedProfiles(): List<TargetProfile> = TargetAuthorizationPolicy.getLauncherAuthorizedProfiles(targetRegistryStore)
    private fun targetMetaFor(pkg: String): TargetProfile = TargetAuthorizationPolicy.resolveProfile(pkg, targetRegistryStore)
    private fun targetShortName(pkg: String): String = targetMetaFor(pkg).shortName

    private fun refreshAllInspections() {
        executor.execute {
            for (target in authorizedProfiles()) {
                runCatching {
                    val splitSet = InstalledPackageHelper.findInstalledSplitSet(this, target.packageName)
                    if (splitSet != null) {
                        val report = ApkInspector.inspectSplitSet(splitSet)
                        lastInspectionByPkg[target.packageName] = report
                        deployedVersionsByPkg[target.packageName] = report.deployedModuleVersions
                    } else {
                        lastInspectionByPkg[target.packageName] = null
                        deployedVersionsByPkg[target.packageName] = emptyMap()
                    }
                }.onFailure { err ->
                    logLine("Inspect warning (${target.packageName}): ${err.message}")
                }
            }

            runOnUiThread { renderActiveTab() }
        }
    }

    private fun renderActiveTab() {
        for ((tab, views) in navTabViews) {
            val active = (tab == activeTab)
            views.icon.setColorFilter(if (active) TEXT_PRIMARY else TEXT_MUTED)
            views.label.setTextColor(if (active) TEXT_PRIMARY else TEXT_MUTED)
            views.container.background = if (active) {
                roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 14)
            } else {
                null
            }
        }

        tabContentContainer.removeAllViews()
        when (activeTab) {
            NavTab.APPS -> renderAppsTab()
            NavTab.MODULES -> renderModulesTab()
            NavTab.HISTORY -> renderHistoryTab()
            NavTab.DIAGNOSTICS -> renderDiagnosticsTab()
        }
    }

    // ==================== TAB 1: APLIKASI ====================
    private fun renderAppsTab() {
        tabContentContainer.addView(sectionHeader("PILIH APLIKASI TARGET"))

        // High-Contrast Horizontally Scrollable Target Switcher Cards (scales dynamically with TargetRegistry!)
        val selectorScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = marginBottom(14)
        }
        val selectorRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val profiles = authorizedProfiles()
        if (profiles.none { it.packageName == selectedTargetPkg } && profiles.isNotEmpty()) {
            selectedTargetPkg = profiles.first().packageName
        }
        for ((idx, target) in profiles.withIndex()) {
            val isSel = (target.packageName == selectedTargetPkg)
            val rep = lastInspectionByPkg[target.packageName]
            val depCount = deployedVersionsByPkg[target.packageName]?.size ?: 0
            val miniStatus = when {
                rep == null -> "Belum terpasang"
                depCount > 0 -> "$depCount modul aktif"
                else -> "${rep.splits.size} APK • Asli"
            }
            val dotColor = when {
                rep == null -> TEXT_MUTED
                depCount > 0 -> EMERALD_OK
                else -> CYAN_INFO
            }

            val pillCard = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(13), dp(12), dp(13), dp(12))
                background = if (isSel) {
                    GradientDrawable(
                        GradientDrawable.Orientation.TL_BR,
                        intArrayOf(Color.parseColor("#2B1854"), Color.parseColor("#1A1233"))
                    ).apply {
                        setStroke(dp(2), VIOLET_PRIMARY)
                        cornerRadius = dp(16).toFloat()
                    }
                } else {
                    roundedBox(SURFACE_CARD, STROKE_SUBTLE, 16)
                }
                layoutParams = LinearLayout.LayoutParams(dp(138), LinearLayout.LayoutParams.WRAP_CONTENT).apply {
                    if (idx < profiles.lastIndex) marginEnd = dp(8)
                }
                setOnClickListener {
                    selectedTargetPkg = target.packageName
                    renderActiveTab()
                }

                // Top icon + kind chip
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addView(tintedIcon(iconResForProfile(target), if (isSel) LILAC_SOFT else TEXT_MUTED, 18).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(6) }
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = target.kindLabel
                        textSize = 10f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(if (isSel) LILAC_SOFT else TEXT_MUTED)
                    })
                })

                // Target Name
                addView(TextView(this@MainActivity).apply {
                    text = target.shortName
                    textSize = 14f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(if (isSel) TEXT_PRIMARY else TEXT_SECONDARY)
                    setPadding(0, dp(6), 0, dp(4))
                })

                // Status dot + short label
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    addView(View(this@MainActivity).apply {
                        background = GradientDrawable().apply {
                            shape = GradientDrawable.OVAL
                            setColor(dotColor)
                        }
                        layoutParams = LinearLayout.LayoutParams(dp(7), dp(7)).apply { marginEnd = dp(6) }
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = miniStatus
                        textSize = 11f
                        setTextColor(if (isSel) TEXT_PRIMARY else TEXT_MUTED)
                    })
                })
            }
            selectorRow.addView(pillCard)
        }
        selectorScroll.addView(selectorRow)
        tabContentContainer.addView(selectorScroll)

        // Hero Card for Selected Target
        val targetMeta = targetMetaFor(selectedTargetPkg)
        val report = lastInspectionByPkg[selectedTargetPkg]
        val hasBaseline = CleanBaselineVault.hasBaseline(selectedTargetPkg, baselineVaultRoot)
        val allTargetRecs = registryStore.listRecords().filter { it.targetPackage == selectedTargetPkg }
        val enabledRecs = allTargetRecs.filter { it.enabled }
        val enabledMap = enabledRecs.associate { it.moduleId to it.versionCode }
        val deployedMap = deployedVersionsByPkg[selectedTargetPkg].orEmpty()
        val hasPending = enabledMap != deployedMap
        val savedSignedDir = File(savedOutputDirFor(selectedTargetPkg), "signed")
        val savedApks = if (savedSignedDir.exists()) {
            savedSignedDir.listFiles { f -> f.isFile && f.name.endsWith(".apk") }.orEmpty().toList()
        } else emptyList()
        val hasSavedBuild = savedApks.any { it.name == "base.apk" }
        val isSameSigner = report != null &&
            report.signing.signerCertSha256.equals(localTargetSignerSha, ignoreCase = true)

        val heroCard = makeCard().apply {
            // App Header Row
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginBottom(12)

                addView(LinearLayout(this@MainActivity).apply {
                    gravity = Gravity.CENTER
                    background = roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 14)
                    layoutParams = LinearLayout.LayoutParams(dp(46), dp(46)).apply { marginEnd = dp(12) }
                    addView(tintedIcon(iconResForProfile(targetMeta), LILAC_SOFT, 22))
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    addView(TextView(this@MainActivity).apply {
                        text = targetMeta.displayName
                        textSize = 16.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(TEXT_PRIMARY)
                    })
                    val sub = if (report != null) {
                        "v${report.manifest.versionName}  •  ${report.splits.size} paket APK" +
                            if (hasBaseline) "  •  Backup Asli Tersimpan" else ""
                    } else if (hasBaseline) {
                        "Belum terpasang  •  Backup Asli Tersimpan"
                    } else {
                        "Belum terpasang di perangkat"
                    }
                    addView(TextView(this@MainActivity).apply {
                        text = sub
                        textSize = 11.5f
                        setTextColor(TEXT_SECONDARY)
                        setPadding(0, dp(2), 0, 0)
                    })
                })
            })

            // Friendly Status Pill
            val (badgeLabel, badgeFg, badgeBg) = when {
                report == null && !hasBaseline -> Triple("Pasang versi asli terlebih dulu", AMBER_WARN, AMBER_BG)
                report == null && hasBaseline -> Triple("Backup Asli Siap Diproses", CYAN_INFO, SURFACE_ELEVATED)
                hasPending && enabledRecs.isNotEmpty() -> Triple("${enabledRecs.size} modul siap diterapkan", AMBER_WARN, AMBER_BG)
                deployedMap.isNotEmpty() -> Triple("${deployedMap.size} Modul Aktif & Berjalan", EMERALD_OK, EMERALD_BG)
                else -> Triple("Aplikasi Asli (Belum ada modul)", TEXT_SECONDARY, SURFACE_ELEVATED)
            }
            addView(statusPill(badgeLabel, badgeFg, badgeBg).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(12) }
            })

            // Friendly Active / Selected Modules List (no code dumps!)
            if (enabledRecs.isNotEmpty()) {
                val listBox = LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 12)
                    layoutParams = marginBottom(14)
                }
                listBox.addView(TextView(this@MainActivity).apply {
                    text = "Modul Dipilih untuk ${targetMeta.shortName}"
                    textSize = 11f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_SECONDARY)
                    setPadding(0, 0, 0, dp(6))
                })
                for (rec in enabledRecs) {
                    val activeNow = deployedMap[rec.moduleId] == rec.versionCode
                    listBox.addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(0, dp(3), 0, dp(3))
                        addView(tintedIcon(
                            R.drawable.ic_check_circle,
                            if (activeNow) EMERALD_OK else AMBER_WARN,
                            15
                        ).apply {
                            layoutParams = LinearLayout.LayoutParams(dp(15), dp(15)).apply { marginEnd = dp(8) }
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = "${rec.name}  v${rec.version}"
                            textSize = 12.5f
                            setTextColor(TEXT_PRIMARY)
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = if (activeNow) "Aktif" else "Menunggu"
                            textSize = 10.5f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(if (activeNow) EMERALD_OK else AMBER_WARN)
                        })
                    })
                }
                addView(listBox)
            }

            // Per-Target Saved Preset Profiles Row (v2.0.0)
            val savedProfiles = profileStore.listForTarget(selectedTargetPkg)
            if (allTargetRecs.isNotEmpty()) {
                val presetScroll = HorizontalScrollView(this@MainActivity).apply {
                    isHorizontalScrollBarEnabled = false
                    layoutParams = marginBottom(10)
                }
                val presetRow = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.HORIZONTAL }
                presetRow.addView(iconChip("Simpan Preset", R.drawable.ic_plus_circle, LILAC_SOFT) {
                    promptSavePresetProfile(selectedTargetPkg, enabledMap)
                })
                for (prof in savedProfiles) {
                    presetRow.addView(iconChip(prof.name, R.drawable.ic_layers, CYAN_INFO) {
                        applyPresetProfile(prof)
                    }.apply {
                        setOnLongClickListener {
                            profileStore.deleteProfile(prof.profileId)
                            toast("Preset '${prof.name}' dihapus")
                            renderActiveTab()
                            true
                        }
                    })
                }
                presetScroll.addView(presetRow)
                addView(presetScroll)
            }

            // Primary CTA Button
            if (enabledRecs.isEmpty()) {
                addView(primaryActionButton(
                    label = "Pilih / Impor Modul untuk ${targetMeta.shortName}",
                    iconRes = R.drawable.ic_plus_circle
                ) {
                    activeTab = NavTab.MODULES
                    renderActiveTab()
                })
            } else {
                addView(primaryActionButton(
                    label = "Terapkan ${enabledRecs.size} Modul ke ${targetMeta.shortName}",
                    iconRes = R.drawable.ic_spark_forge
                ) {
                    runPatchForTarget(selectedTargetPkg)
                })
            }

            // Offline .apk / .apks / .xapk Clean Baseline Import (works even before target is installed!)
            if (!hasBaseline) {
                addView(secondaryActionButton(
                    label = "Impor Baseline Offline (.apk / .apks / .xapk)",
                    iconRes = R.drawable.ic_upload,
                    accentColor = CYAN_INFO
                ) {
                    launchOfflineBaselinePicker()
                })
            }

            // Smart Install / Uninstall Action Area
            if (hasSavedBuild) {
                val installLabel = if (isSameSigner || report == null) {
                    "Pasang ${targetMeta.shortName} (${savedApks.size} APK)"
                } else {
                    "Langkah 2: Pasang Hasil Mod (${savedApks.size} APK)"
                }

                if (report != null && !isSameSigner) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Pemasangan pertama kali memerlukan hapus versi asli terlebih dulu (data aplikasi target akan direset)."
                        textSize = 11f
                        setTextColor(AMBER_WARN)
                        setPadding(dp(4), dp(10), dp(4), dp(4))
                    })
                    addView(secondaryActionButton(
                        label = "Langkah 1: Hapus Versi Asli ${targetMeta.shortName}",
                        iconRes = R.drawable.ic_trash,
                        accentColor = AMBER_WARN
                    ) {
                        launchUninstall(selectedTargetPkg)
                    })
                }

                addView(secondaryActionButton(
                    label = installLabel,
                    iconRes = R.drawable.ic_download,
                    accentColor = EMERALD_OK
                ) {
                    runInstallSaved(selectedTargetPkg)
                })
            } else if (report != null && !isSameSigner) {
                addView(secondaryActionButton(
                    label = "Hapus ${targetMeta.shortName} (Opsional)",
                    iconRes = R.drawable.ic_trash,
                    accentColor = TEXT_SECONDARY
                ) {
                    launchUninstall(selectedTargetPkg)
                })
            }
        }
        tabContentContainer.addView(heroCard)

        // Dynamic General-Purpose Target Registry & 5-State Inspector Card
        tabContentContainer.addView(sectionHeader("TARGET REGISTRY & INSPEKSI APLIKASI"))
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Dukungan Aplikasi Modular Fleksibel"
                textSize = 15.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Tambahkan target baru lewat file .target.json atau inspeksi aplikasi/APK mana pun secara baca-saja tanpa perlu rebuild Asa Forge."
                textSize = 11.5f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, dp(4), 0, dp(10))
            })

            val actionRow = LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = marginBottom(8)
            }
            actionRow.addView(iconChip("Impor Target (.aftarget/.json)", R.drawable.ic_plus_circle, LILAC_SOFT) {
                launchTargetDescriptorPicker()
            })
            actionRow.addView(iconChip("Inspeksi Aplikasi / APK", R.drawable.ic_shield_lock, CYAN_INFO) {
                showInspectTargetChoiceDialog()
            })
            addView(actionRow)

            // List user-registered external targets
            val externalDescs = targetRegistryStore.listAllDescriptors().filter { !it.builtIn }
            if (externalDescs.isNotEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Target Eksternal Terdaftar (${externalDescs.size})"
                    textSize = 11f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(6), 0, dp(4))
                })
                for (d in externalDescs) {
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(10), dp(8), dp(10), dp(8))
                        background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 10)
                        layoutParams = marginBottom(6)
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            addView(TextView(this@MainActivity).apply {
                                text = "${d.displayName} (${d.authorizationBasis.name})"
                                textSize = 12f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(TEXT_PRIMARY)
                            })
                            addView(TextView(this@MainActivity).apply {
                                text = "${d.packageName} • ${d.hostContract.name}"
                                textSize = 10.5f
                                setTextColor(TEXT_MUTED)
                            })
                        })
                        addView(iconChip("Hapus", R.drawable.ic_trash, ROSE_DANGER) {
                            targetRegistryStore.removeUserDescriptor(d.packageName)
                            if (selectedTargetPkg == d.packageName) {
                                selectedTargetPkg = TargetAuthorizationPolicy.SANDBOX_BASIC_PACKAGE
                            }
                            showBanner("Target ${d.displayName} dihapus dari registry.", TEXT_SECONDARY, R.drawable.ic_info)
                            refreshAllInspections()
                        })
                    })
                }
            }

            // Latest 5-State Evaluation Report (SUPPORTED / UNSUPPORTED / INCOMPATIBLE / AUTHORIZATION_REQUIRED / TECHNICALLY_BLOCKED)
            val evalRep = lastEvaluatedTargetReport
            if (evalRep != null) {
                val (fg, bg) = when (evalRep.status) {
                    TargetStatus.SUPPORTED -> EMERALD_OK to EMERALD_BG
                    TargetStatus.UNSUPPORTED -> CYAN_INFO to SURFACE_ELEVATED
                    TargetStatus.INCOMPATIBLE -> AMBER_WARN to AMBER_BG
                    TargetStatus.AUTHORIZATION_REQUIRED -> AMBER_WARN to AMBER_BG
                    TargetStatus.TECHNICALLY_BLOCKED -> ROSE_DANGER to ROSE_BG
                    TargetStatus.POLICY_DENIED -> ROSE_DANGER to ROSE_BG
                }
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(12), dp(10), dp(12), dp(10))
                    background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 12)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(6) }
                    addView(TextView(this@MainActivity).apply {
                        text = lastEvaluatedTargetLabel ?: evalRep.packageName
                        textSize = 13.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(TEXT_PRIMARY)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = evalRep.packageName
                        textSize = 11f
                        setTextColor(TEXT_MUTED)
                        setPadding(0, 0, 0, dp(6))
                    })
                    addView(statusPill("${evalRep.status.name} • ${evalRep.status.labelId}", fg, bg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { bottomMargin = dp(6) }
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = evalRep.primaryReason
                        textSize = 11.5f
                        setTextColor(TEXT_SECONDARY)
                    })
                    addView(TextView(this@MainActivity).apply {
                        val rtLabel = if (evalRep.runtimeTested) "Runtime diuji" else "Runtime belum diuji"
                        text = "Kebijakan: ${evalRep.policy.decision.name} • Otorisasi: ${evalRep.authorization.status.name} • Teknis: ${evalRep.technical.status.name} ($rtLabel)"
                        textSize = 10.5f
                        setTextColor(TEXT_MUTED)
                        setPadding(0, dp(4), 0, 0)
                    })
                    if (evalRep.protectionIndications.isNotEmpty()) {
                        addView(TextView(this@MainActivity).apply {
                            text = "Indikasi Proteksi (Non-Blokir): " + evalRep.protectionIndications.joinToString(", ") { it.code }
                            textSize = 10.5f
                            setTextColor(CYAN_INFO)
                            setPadding(0, dp(5), 0, 0)
                        })
                    }
                    if (evalRep.verifiedBarriers.isNotEmpty()) {
                        addView(TextView(this@MainActivity).apply {
                            text = "Penghalang Terverifikasi: " + evalRep.verifiedBarriers.joinToString(", ") { "${it.code} (${it.stage.name})" }
                            textSize = 10.5f
                            setTextColor(ROSE_DANGER)
                            setPadding(0, dp(4), 0, 0)
                        })
                    }
                })
            }
        })
    }

    // ==================== TAB 2: MODUL ====================
    private fun renderModulesTab() {
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Koleksi Modul (.afmod)"
                textSize = 16.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Tambahkan modul offline tanpa membangun ulang Asa Forge."
                textSize = 12f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, dp(4), 0, dp(12))
            })
            addView(primaryActionButton(
                label = "Impor Modul (.afmod)",
                iconRes = R.drawable.ic_plus_circle
            ) {
                launchAfmodPicker()
            })
        })

        val allRecords = registryStore.listRecords()
        if (allRecords.isEmpty()) {
            tabContentContainer.addView(makeCard().apply {
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(20), dp(28), dp(20), dp(28))
                addView(tintedIcon(R.drawable.ic_nav_modules, TEXT_MUTED, 32).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(32), dp(32)).apply { bottomMargin = dp(10) }
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada modul terpasang"
                    textSize = 14.5f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_PRIMARY)
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Ketuk tombol Impor Modul di atas untuk memilih file .afmod dari penyimpanan."
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(6), 0, 0)
                })
            })
            return
        }

        // v2.0.0 Search Bar & Filter Chips on Modules Tab
        val searchBox = EditText(this).apply {
            hint = "Cari modul berdasarkan nama, target, atau pembuat..."
            setHintTextColor(TEXT_MUTED)
            setTextColor(TEXT_PRIMARY)
            setText(moduleSearchQuery)
            textSize = 13f
            isSingleLine = true
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 13)
            layoutParams = marginBottom(10)
            setOnEditorActionListener { v, _, _ ->
                moduleSearchQuery = v.text.toString().trim()
                renderActiveTab()
                true
            }
        }
        val searchRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(8)
            addView(searchBox.apply {
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            })
            addView(iconChip(if (moduleSearchQuery.isBlank()) "Cari" else "Reset", R.drawable.ic_refresh, LILAC_SOFT) {
                moduleSearchQuery = if (moduleSearchQuery.isBlank()) searchBox.text.toString().trim() else ""
                renderActiveTab()
            })
        }
        tabContentContainer.addView(searchRow)

        val filterScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = marginBottom(10)
        }
        val filterRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val filterOptions = mutableListOf("ALL" to "Semua", "ENABLED" to "Aktif")
        for (p in authorizedProfiles()) {
            filterOptions += p.packageName to p.shortName
        }
        for ((key, lbl) in filterOptions) {
            val active = (moduleFilterKey == key)
            filterRow.addView(iconChip(lbl, R.drawable.ic_nav_modules, if (active) VIOLET_GLOW else TEXT_SECONDARY) {
                moduleFilterKey = key
                renderActiveTab()
            })
        }
        filterScroll.addView(filterRow)
        tabContentContainer.addView(filterScroll)

        val qLower = moduleSearchQuery.lowercase()
        val filteredRecords = allRecords.filter { rec ->
            val matchesFilter = when (moduleFilterKey) {
                "ALL" -> true
                "ENABLED" -> rec.enabled
                else -> rec.targetPackage == moduleFilterKey
            }
            val matchesSearch = qLower.isEmpty() ||
                rec.name.lowercase().contains(qLower) ||
                rec.moduleId.lowercase().contains(qLower) ||
                rec.author.lowercase().contains(qLower) ||
                targetShortName(rec.targetPackage).lowercase().contains(qLower)
            matchesFilter && matchesSearch
        }

        tabContentContainer.addView(sectionHeader("MODUL TERPASANG (${filteredRecords.size}/${allRecords.size})"))

        for (rec in filteredRecords) {
            val deployedForTarget = deployedVersionsByPkg[rec.targetPackage].orEmpty()
            val isExactVersionDeployed = deployedForTarget[rec.moduleId] == rec.versionCode
            val state = when {
                rec.enabled && isExactVersionDeployed -> ModuleLifecycleState.ACTIVE
                rec.enabled && !isExactVersionDeployed -> ModuleLifecycleState.PENDING_CHANGES
                !rec.enabled && isExactVersionDeployed -> ModuleLifecycleState.PENDING_CHANGES
                else -> ModuleLifecycleState.INSTALLED
            }
            val (stateText, stateFg, stateBg) = when (state) {
                ModuleLifecycleState.ACTIVE -> Triple("Aktif", EMERALD_OK, EMERALD_BG)
                ModuleLifecycleState.PENDING_CHANGES -> Triple("Perlu Diterapkan", AMBER_WARN, AMBER_BG)
                else -> Triple("Nonaktif", TEXT_MUTED, SURFACE_ELEVATED)
            }
            val trustText = when (rec.trustLevel) {
                PublisherTrustLevel.TRUSTED_BUILTIN -> "Resmi"
                PublisherTrustLevel.TRUSTED_USER_PINNED -> "Disetujui"
                else -> "Tak Dikenal"
            }

            tabContentContainer.addView(makeCard().apply {
                // Header Row: Name + Version + Native Switch
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL

                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = rec.name
                            textSize = 15f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(TEXT_PRIMARY)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = "v${rec.version}  •  ${rec.author}"
                            textSize = 11.5f
                            setTextColor(TEXT_SECONDARY)
                            setPadding(0, dp(2), 0, 0)
                        })
                    })

                    addView(Switch(this@MainActivity).apply {
                        isChecked = rec.enabled
                        thumbTintList = ColorStateList.valueOf(if (rec.enabled) VIOLET_GLOW else TEXT_MUTED)
                        trackTintList = ColorStateList.valueOf(if (rec.enabled) SURFACE_ACTIVE else STROKE_SUBTLE)
                        setOnCheckedChangeListener { _, checked ->
                            registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, checked)
                            selectedTargetPkg = rec.targetPackage
                            val verb = if (checked) "diaktifkan" else "dinonaktifkan"
                            showBanner(
                                "${rec.name} $verb — buka tab Aplikasi lalu ketuk Terapkan Mod.",
                                if (checked) VIOLET_GLOW else TEXT_SECONDARY,
                                R.drawable.ic_spark_forge
                            )
                            renderActiveTab()
                        }
                    })
                })

                // Badges Row: Lifecycle + Target + Trust
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, dp(10), 0, dp(10))
                    addView(statusPill(stateText, stateFg, stateBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(targetShortName(rec.targetPackage), LILAC_SOFT, SURFACE_ELEVATED).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(trustText, CYAN_INFO, SURFACE_ELEVATED))
                })

                // Action Chips with Lucide Icons
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    addView(iconChip("Detail", R.drawable.ic_info, CYAN_INFO) { showModuleDetailsDialog(rec) })
                    addView(iconChip("Ekspor", R.drawable.ic_upload, LILAC_SOFT) { launchAfmodExport(rec) })
                    addView(iconChip("Hapus", R.drawable.ic_trash, ROSE_DANGER) {
                        registryStore.deleteModuleVersion(rec.moduleId, rec.versionCode)
                        logLine("Deleted ${rec.moduleId} v${rec.version}")
                        showBanner("${rec.name} v${rec.version} dihapus.", TEXT_SECONDARY, R.drawable.ic_trash)
                        renderActiveTab()
                    })
                })
            })
        }
    }

    // ==================== TAB 3: RIWAYAT & PEMULIHAN ====================
    private fun renderHistoryTab() {
        val targetMeta = targetMetaFor(selectedTargetPkg)

        tabContentContainer.addView(sectionHeader("PEMULIHAN VERSI (${targetMeta.shortName.uppercase()})"))
        tabContentContainer.addView(makeCard().apply {
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginBottom(8)
                addView(tintedIcon(R.drawable.ic_rotate_ccw, AMBER_WARN, 18).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Pemulihan Cepat APK"
                    textSize = 15f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_PRIMARY)
                })
            })
            addView(TextView(this@MainActivity).apply {
                text = "Mengembalikan versi mod sebelumnya tidak menghapus data aplikasi. Kembali ke versi asli tanpa mod memerlukan hapus aplikasi terlebih dulu."
                textSize = 11.5f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, 0, 0, dp(12))
            })

            val snapshots = rollbackManager.listSnapshots(selectedTargetPkg)
            if (snapshots.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada cadangan versi untuk ${targetMeta.shortName}."
                    textSize = 12f
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(4), 0, dp(8))
                })
            } else {
                for (snap in snapshots) {
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(12), dp(10), dp(12), dp(10))
                        background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 12)
                        layoutParams = marginBottom(8)

                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            addView(TextView(this@MainActivity).apply {
                                text = snap.label
                                textSize = 13f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(TEXT_PRIMARY)
                            })
                            addView(TextView(this@MainActivity).apply {
                                text = "${snap.timestampUtc}  •  ${snap.splitCount} APK"
                                textSize = 11f
                                setTextColor(TEXT_MUTED)
                            })
                        })

                        addView(iconChip("Pulihkan", R.drawable.ic_rotate_ccw, EMERALD_OK) {
                            restoreRollbackSnapshot(snap)
                        })
                    })
                }
            }

            if (CleanBaselineVault.hasBaseline(selectedTargetPkg, baselineVaultRoot)) {
                addView(secondaryActionButton(
                    label = "Kembalikan ${targetMeta.shortName} ke Versi Asli",
                    iconRes = R.drawable.ic_trash,
                    accentColor = ROSE_DANGER
                ) {
                    confirmCleanBaselineRestore(selectedTargetPkg)
                })
            }
        })

        val entries = historyStore.listEntries()
        tabContentContainer.addView(sectionHeader("AKTIVITAS TERBARU (${entries.size})"))
        if (entries.isEmpty()) {
            tabContentContainer.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada aktivitas tercatat."
                    textSize = 12f
                    setTextColor(TEXT_MUTED)
                })
            })
        } else {
            val timelineCard = makeCard()
            for ((idx, e) in entries.take(15).withIndex()) {
                val (iconRes, tint, actionTitle) = when (e.action) {
                    "IMPORT_AFMOD" -> Triple(R.drawable.ic_plus_circle, VIOLET_GLOW, "Impor Modul")
                    "PATCH_BUILD" -> Triple(R.drawable.ic_spark_forge, LILAC_SOFT, "Bangun Mod")
                    "INSTALL_SESSION" -> Triple(R.drawable.ic_download, EMERALD_OK, "Pemasangan")
                    "APK_ROLLBACK" -> Triple(R.drawable.ic_rotate_ccw, AMBER_WARN, "Pemulihan APK")
                    else -> Triple(R.drawable.ic_info, CYAN_INFO, e.action)
                }
                timelineCard.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, dp(8), 0, dp(8))
                    addView(LinearLayout(this@MainActivity).apply {
                        gravity = Gravity.CENTER
                        background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 10)
                        layoutParams = LinearLayout.LayoutParams(dp(34), dp(34)).apply { marginEnd = dp(10) }
                        addView(tintedIcon(iconRes, tint, 16))
                    })
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = "$actionTitle  •  ${targetShortName(e.targetPackage)}"
                            textSize = 13f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(TEXT_PRIMARY)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = "${e.summary}\n${e.timestampUtc}"
                            textSize = 11f
                            setTextColor(TEXT_MUTED)
                        })
                    })
                })
                if (idx < entries.take(15).lastIndex) {
                    timelineCard.addView(View(this).apply {
                        setBackgroundColor(STROKE_SUBTLE)
                        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
                    })
                }
            }
            tabContentContainer.addView(timelineCard)
        }
    }

    // ==================== TAB 4: INFO & DIAGNOSTIK ====================
    private fun renderDiagnosticsTab() {
        tabContentContainer.addView(sectionHeader("TENTANG ASA FORGE"))
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Asa Forge v$APP_VERSION"
                textSize = 16f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Platform modul offline-first untuk Android 16 ARM64 non-root.\nTanpa koneksi internet, tanpa iklan, dan aman dengan verifikasi tanda tangan kriptografi."
                textSize = 12f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, dp(4), 0, dp(12))
            })
            addView(infoRow("Sistem Perangkat", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) • ${Build.SUPPORTED_ABIS.firstOrNull()}"))
            addView(infoRow("Mode Jaringan", "100% Offline (0 Izin Internet)"))
            addView(infoRow("ID Integritas APK", launcherApkSha.take(20) + "..."))
            addView(infoRow("Kunci Lokal Target", localTargetSignerSha.take(23) + "..."))

            addView(primaryActionButton(
                label = "Ekspor Log Diagnostik (.txt)",
                iconRes = R.drawable.ic_upload
            ) {
                val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "text/plain"
                    putExtra(Intent.EXTRA_TITLE, "asaforge-diagnostics.txt")
                }
                @Suppress("DEPRECATION")
                startActivityForResult(intent, REQ_EXPORT_DIAG)
            })
        })

        // Trusted Publishers
        val builtin = trustStore.getBuiltinFingerprints()
        val pinned = trustStore.getUserPinnedFingerprints()
        tabContentContainer.addView(sectionHeader("PENERBIT MODUL TEPERCAYA"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Penerbit Resmi Bawaan", "${builtin.size} kunci Ed25519 terverifikasi"))
            addView(infoRow("Penerbit Tambahan Pengguna", "${pinned.size} kunci disetujui"))
            for (fp in pinned) {
                addView(secondaryActionButton(
                    label = "Cabut Izin ${fp.take(17)}...",
                    iconRes = R.drawable.ic_trash,
                    accentColor = ROSE_DANGER
                ) {
                    trustStore.unpinPublisherFingerprint(fp)
                    logLine("Unpinned publisher $fp")
                    renderActiveTab()
                })
            }
        })

        // Collapsible Technical Log (hidden by default so UI stays clean for players!)
        tabContentContainer.addView(makeCard().apply {
            addView(secondaryActionButton(
                label = if (showRawConsoleLog) "Sembunyikan Log Teknis" else "Tampilkan Log Teknis (Pengembang)",
                iconRes = R.drawable.ic_nav_diagnostics,
                accentColor = TEXT_SECONDARY
            ) {
                showRawConsoleLog = !showRawConsoleLog
                renderActiveTab()
            })
            if (showRawConsoleLog) {
                addView(TextView(this@MainActivity).apply {
                    text = diagBuffer.toString()
                    textSize = 10.5f
                    typeface = Typeface.MONOSPACE
                    setTextColor(TEXT_SECONDARY)
                    setPadding(dp(10), dp(10), dp(10), dp(10))
                    background = roundedBox(BG_OBSIDIAN, STROKE_SUBTLE, 10)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(8) }
                })
            }
        })
    }

    // ==================== CORE ACTIONS WITH ANIMATED AF LOADER ====================
    private fun runPatchForTarget(pkg: String) {
        val meta = targetMetaFor(pkg)
        loadingOverlay.show(
            title = "Memproses ${meta.shortName}",
            subtitle = "Memverifikasi modul terpilih...",
            progressFraction = 0.2f
        )

        executor.execute {
            try {
                logLine("\n=== Clean-Baseline Patch ($pkg) ===")
                val payloads = registryStore.loadVerifiedPayloadsForTarget(pkg)
                require(payloads.isNotEmpty()) {
                    "Belum ada modul aktif untuk ${meta.shortName}."
                }

                runOnUiThread {
                    loadingOverlay.update("Memproses ${meta.shortName}", "Menyiapkan paket dasar bersih...", 0.42f)
                }

                val installed = InstalledPackageHelper.findInstalledSplitSet(this, pkg)
                val installedReport = installed?.let { ApkInspector.inspectSplitSet(it) }

                // Save same-signer snapshot only when target is currently patched with our local signer
                if (installed != null && installedReport != null &&
                    installedReport.signing.signerCertSha256.equals(localTargetSignerSha, ignoreCase = true) &&
                    installedReport.hasAsaRuntimeConfig
                ) {
                    val prevLabel = "${installedReport.deployedModuleIds.size} modul sebelumnya"
                    rollbackManager.saveSnapshot(
                        targetPackage = pkg,
                        label = prevLabel,
                        signerSha256 = localTargetSignerSha,
                        moduleIds = installedReport.deployedModuleIds,
                        apkFiles = installed.allApks
                    )
                    logLine("Saved same-signer pre-update snapshot ($prevLabel).")
                }

                val baseline = CleanBaselineVault.resolveOrCapture(pkg, installed, baselineVaultRoot)
                val stagingDir = File(cacheDir, "asaforge_stage_$pkg")
                val staged = SplitApkManager.stageSplitSet(baseline.splitSet, stagingDir)
                val bridgeDex = assets.open("asaforge/asa-bridge-runtime.dex").use { it.readBytes() }
                val outDir = savedOutputDirFor(pkg)

                runOnUiThread {
                    loadingOverlay.update(
                        "Memproses ${meta.shortName}",
                        "Menyematkan ${payloads.size} modul & menandatangani APK...",
                        0.72f
                    )
                }

                val needsNativeBridge = meta.supportsLuaHost || payloads.any { it.negotiatedApiVersion >= 2 }
                val bridgeNativeLibs = if (needsNativeBridge) {
                    val bytes = assets.open("asaforge/libasa_bridge_native.so").use { it.readBytes() }
                    mapOf("libasa_bridge_native.so" to bytes)
                } else {
                    emptyMap()
                }

                val result = MultiModulePackager.patchAndSignMultiModule(
                    cleanBaselineSplitSet = staged,
                    bridgeRuntimeDexBytes = bridgeDex,
                    modules = payloads,
                    outputDir = outDir,
                    signingManager = signingManager,
                    builtinTrustedFingerprints = trustStore.getBuiltinFingerprints(),
                    userPinnedFingerprints = trustStore.getUserPinnedFingerprints(),
                    enforcePublisherTrust = true,
                    bridgeNativeLibsArm64 = bridgeNativeLibs,
                    targetRegistry = targetRegistryStore
                )
                stagingDir.deleteRecursively()

                runOnUiThread {
                    loadingOverlay.update("Hampir Selesai", "Menyimpan cadangan pemulihan...", 0.94f)
                }

                val buildLabel = payloads.joinToString(", ") { "${it.name} v${it.version}" }
                rollbackManager.saveSnapshot(
                    targetPackage = pkg,
                    label = buildLabel,
                    signerSha256 = result.signerCertSha256,
                    moduleIds = result.orderedModuleIds,
                    apkFiles = result.signedSplitSet.allApks
                )

                val baseSha = result.outputSha256ByName["base.apk"] ?: ""
                historyStore.append(
                    action = "PATCH_BUILD",
                    targetPackage = pkg,
                    summary = "Selesai membangun ${result.signedSplitSet.allApks.size} APK ($buildLabel)",
                    moduleIds = result.orderedModuleIds,
                    outputSha256 = baseSha
                )

                val signerMatches = installedReport != null &&
                    installedReport.signing.signerCertSha256.equals(result.signerCertSha256, ignoreCase = true)
                logLine(
                    "PATCH_SAVED_OK splits=${result.signedSplitSet.allApks.size} bridge=${result.bridgeDexName} " +
                        "mods=${result.moduleDexById} verified=${result.verifiedByApkVerifier}"
                )

                runOnUiThread {
                    loadingOverlay.dismiss()
                    val msg = if (signerMatches || installed == null) {
                        "${meta.shortName} siap! Ketuk tombol Pasang di bawah."
                    } else {
                        "${meta.shortName} siap! Hapus versi asli dulu (Langkah 1), lalu Pasang (Langkah 2)."
                    }
                    showBanner(msg, EMERALD_OK, R.drawable.ic_check_circle)
                    renderActiveTab()
                }
            } catch (e: Exception) {
                logLine("PATCH_ERROR: ${e.javaClass.simpleName}: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    val msg = e.message ?: "Gagal memproses modul."
                    showBanner(msg, ROSE_DANGER, R.drawable.ic_info)
                    toast(msg)
                }
            }
        }
    }

    private fun runInstallSaved(pkg: String) {
        val meta = targetMetaFor(pkg)
        loadingOverlay.show(
            title = "Memasang ${meta.shortName}",
            subtitle = "Menyiapkan sesi pemasangan Android...",
            progressFraction = 0.55f
        )
        executor.execute {
            try {
                val signedDir = File(savedOutputDirFor(pkg), "signed")
                require(File(signedDir, "base.apk").exists()) {
                    "Belum ada hasil mod untuk ${meta.shortName}. Ketuk Terapkan Mod terlebih dulu."
                }
                val sessionId = InstallationManager.installSplitSet(this, SplitApkManager.resolveFromDirectory(signedDir))
                logLine("Committed PackageInstaller session #$sessionId for $pkg")
            } catch (e: Exception) {
                logLine("INSTALL_ERROR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    val msg = e.message ?: "Gagal memulai pemasangan."
                    showBanner(msg, ROSE_DANGER, R.drawable.ic_info)
                    toast(msg)
                }
            }
        }
    }

    private fun restoreRollbackSnapshot(snap: RollbackSnapshotMeta) {
        loadingOverlay.show(
            title = "Memulihkan Versi",
            subtitle = "Menyiapkan paket ${snap.label}...",
            progressFraction = 0.6f
        )
        executor.execute {
            try {
                val splitSet = SplitApkManager.resolveFromDirectory(snap.snapshotDir)
                val sessionId = InstallationManager.installSplitSet(this, splitSet)
                historyStore.append(
                    action = "APK_ROLLBACK",
                    targetPackage = snap.targetPackage,
                    summary = "Memulihkan ${snap.label}",
                    moduleIds = snap.moduleIds
                )
                logLine("Committed rollback snapshot ${snap.snapshotId} (session #$sessionId)")
            } catch (e: Exception) {
                logLine("ROLLBACK_ERROR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Gagal memulihkan versi: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            }
        }
    }

    private fun confirmCleanBaselineRestore(pkg: String) {
        val meta = targetMetaFor(pkg)
        val currentlyInstalled = lastInspectionByPkg[pkg] != null
        val builder = AlertDialog.Builder(this)
            .setTitle("Kembalikan ${meta.shortName} ke Versi Asli?")
            .setMessage(
                "Ini akan memasang ulang APK asli tanpa mod.\n\n" +
                    "PERHATIAN: Karena kunci tanda tangan berbeda, Android mewajibkan menghapus versi mod terlebih dahulu, yang akan mereset data aplikasi ${meta.shortName}."
            )
            .setNegativeButton("Batal", null)

        if (currentlyInstalled) {
            builder.setNeutralButton("1. Hapus Versi Mod") { _, _ -> launchUninstall(pkg) }
        }
        builder.setPositiveButton(if (currentlyInstalled) "2. Pasang Versi Asli" else "Pasang Versi Asli") { _, _ ->
            loadingOverlay.show("Memulihkan Versi Asli", "Menyiapkan paket asli ${meta.shortName}...", 0.6f)
            executor.execute {
                try {
                    val baseDir = File(baselineVaultRoot, pkg)
                    val splitSet = SplitApkManager.resolveFromDirectory(baseDir)
                    val sessionId = InstallationManager.installSplitSet(this, splitSet)
                    historyStore.append("APK_ROLLBACK", pkg, "Memulihkan versi asli ${meta.shortName}")
                    logLine("Committed Clean Baseline restore (session #$sessionId)")
                } catch (e: Exception) {
                    logLine("BASELINE_RESTORE_ERROR: ${e.message}")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        showBanner("Gagal memulihkan versi asli: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
                    }
                }
            }
        }
        builder.show()
    }

    private fun launchUninstall(pkg: String) {
        logLine("Launching Uninstall for $pkg")
        startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
    }

    private fun showModuleDetailsDialog(rec: RegisteredModuleRecord) {
        val raw = runCatching { registryStore.readRawAfmodBytes(rec) }.getOrNull()
        val parsed = raw?.let {
            runCatching {
                AfmodParser.parseAndVerify(
                    it,
                    trustStore.getBuiltinFingerprints(),
                    trustStore.getUserPinnedFingerprints(),
                    true
                )
            }.getOrNull()
        }
        val msg = if (parsed == null) {
            "Nama: ${rec.name}\nVersi: ${rec.version}\nTarget: ${targetShortName(rec.targetPackage)}"
        } else {
            val m = parsed.manifest
            buildString {
                appendLine("Nama: ${m.name}")
                appendLine("Versi: ${m.version} (kode ${m.versionCode})")
                appendLine("Pembuat: ${m.author}")
                appendLine("Target: ${targetShortName(m.targetPackage)} (${m.targetPackage})")
                appendLine("Arsitektur: ${m.supportedAbis.joinToString()}")
                appendLine("Status Tanda Tangan: ${parsed.signatureReport.trustLevel}")
                appendLine("Jumlah File Isi: ${m.payloads.size} file terverifikasi SHA-256")
            }
        }
        AlertDialog.Builder(this)
            .setTitle(rec.name)
            .setMessage(msg)
            .setPositiveButton("Tutup", null)
            .show()
    }

    private fun launchAfmodPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_IMPORT_AFMOD)
    }

    private fun launchAfmodExport(rec: RegisteredModuleRecord) {
        pendingExportRecord = rec
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/octet-stream"
            putExtra(Intent.EXTRA_TITLE, "${rec.moduleId}-${rec.version}.afmod")
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_EXPORT_AFMOD)
    }

    @Deprecated("Standard Activity result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data?.data == null) return
        val uri = data.data!!
        when (requestCode) {
            REQ_IMPORT_AFMOD -> handleSafAfmodImport(uri)
            REQ_EXPORT_AFMOD -> handleSafAfmodExport(uri)
            REQ_EXPORT_DIAG -> handleSafDiagExport(uri)
            REQ_IMPORT_TARGET_DESC -> handleSafTargetDescriptorImport(uri)
            REQ_INSPECT_EXTERNAL_APK -> handleSafExternalApkInspect(uri)
            REQ_IMPORT_OFFLINE_BASELINE -> handleSafOfflineBaselineImport(uri)
        }
    }

    private fun launchOfflineBaselinePicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_IMPORT_OFFLINE_BASELINE)
    }

    private fun handleSafOfflineBaselineImport(uri: Uri) {
        loadingOverlay.show("Mengimpor Baseline", "Memvalidasi paket .apk / .apks / .xapk offline...", 0.45f)
        executor.execute {
            val tmpFile = File(cacheDir, "offline_baseline_${System.currentTimeMillis()}.bundle")
            try {
                contentResolver.openInputStream(uri)?.use { input ->
                    tmpFile.outputStream().use { output -> input.copyTo(output) }
                } ?: error("Gagal membaca file baseline.")
                val res = CleanBaselineVault.importOfflineBundle(
                    bundleFile = tmpFile,
                    vaultRoot = baselineVaultRoot,
                    expectedPackageName = null
                )
                historyStore.append(
                    action = "IMPORT_BASELINE",
                    targetPackage = res.packageName,
                    summary = "Mengimpor baseline bersih (${res.splitSet.allApks.size} APK)"
                )
                logLine("OFFLINE_BASELINE_OK pkg=${res.packageName} splits=${res.splitSet.allApks.size}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    if (TargetAuthorizationPolicy.isPatchAuthorized(res.packageName, targetRegistryStore)) {
                        selectedTargetPkg = res.packageName
                    }
                    showBanner(
                        "Baseline bersih ${targetShortName(res.packageName)} (${res.splitSet.allApks.size} APK) tersimpan!",
                        EMERALD_OK,
                        R.drawable.ic_check_circle
                    )
                    refreshAllInspections()
                }
            } catch (e: Exception) {
                logLine("OFFLINE_BASELINE_ERR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Baseline ditolak: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            } finally {
                tmpFile.delete()
            }
        }
    }

    private fun promptSavePresetProfile(targetPkg: String, enabledMap: Map<String, Int>) {
        val et = EditText(this).apply {
            hint = "Contoh: Full Kit / Minimal"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Simpan Preset untuk ${targetShortName(targetPkg)}")
            .setMessage("Menyimpan ${enabledMap.size} modul aktif sebagai profil preset cepat.")
            .setView(et)
            .setPositiveButton("Simpan") { _, _ ->
                val name = et.text.toString().trim().ifEmpty { "Preset ${enabledMap.size} Modul" }
                profileStore.saveProfile(name, targetPkg, enabledMap)
                showBanner("Preset '$name' tersimpan!", EMERALD_OK, R.drawable.ic_check_circle)
                renderActiveTab()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun applyPresetProfile(prof: com.asaforge.module.registry.ModulePresetProfile) {
        val allForTarget = registryStore.listRecords().filter { it.targetPackage == prof.targetPackage }
        for (rec in allForTarget) {
            val shouldEnable = prof.enabledModules[rec.moduleId] == rec.versionCode
            registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, shouldEnable)
        }
        showBanner("Preset '${prof.name}' diterapkan — ketuk Terapkan Modul untuk membangun ulang.", CYAN_INFO, R.drawable.ic_spark_forge)
        renderActiveTab()
    }

    private fun launchTargetDescriptorPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_IMPORT_TARGET_DESC)
    }

    private fun launchExternalApkInspectorPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_INSPECT_EXTERNAL_APK)
    }

    private fun showInspectTargetChoiceDialog() {
        AlertDialog.Builder(this)
            .setTitle("Inspeksi Aplikasi / APK")
            .setItems(arrayOf("Pilih Aplikasi Terpasang", "Pilih File .apk Offline (SAF)")) { _, which ->
                if (which == 0) showInstalledAppPickerForInspect() else launchExternalApkInspectorPicker()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun showInstalledAppPickerForInspect() {
        val mainIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = packageManager.queryIntentActivities(mainIntent, 0)
            .mapNotNull { ri ->
                val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                if (pkg == packageName) return@mapNotNull null
                val label = ri.loadLabel(packageManager)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
                pkg to label
            }
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase() }

        if (apps.isEmpty()) {
            toast("Tidak ada aplikasi peluncur yang ditemukan.")
            return
        }
        val labels = apps.map { "${it.second}\n(${it.first})" }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Pilih Aplikasi untuk Inspeksi")
            .setItems(labels) { _, which ->
                val (pkg, label) = apps[which]
                inspectInstalledTarget(pkg, label)
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun inspectInstalledTarget(pkg: String, label: String) {
        loadingOverlay.show("Menginspeksi $label", "Menganalisis kompatibilitas & sinyal integritas...", 0.5f)
        executor.execute {
            runCatching {
                val splitSet = InstalledPackageHelper.findInstalledSplitSet(this, pkg)
                    ?: error("Gagal mengakses paket APK untuk $pkg.")
                val report = ApkInspector.inspectSplitSet(splitSet)
                val signals = IntegritySignalScanner.scan(report)
                val eval = TargetEligibilityEvaluator.evaluate(
                    packageName = report.manifest.packageName,
                    targetVersionCode = report.manifest.versionCode,
                    targetAbis = report.allAbis,
                    descriptor = targetRegistryStore.findDescriptor(report.manifest.packageName),
                    detectedSignals = signals
                )
                lastEvaluatedTargetReport = eval
                lastEvaluatedTargetLabel = "$label (v${report.manifest.versionName})"
                logLine("INSPECT_TARGET $pkg -> status=${eval.status.name} indications=${eval.indications.map { it.code }} barriers=${eval.verifiedBarriers.map { it.code }}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Inspeksi $label: ${eval.status.name} (${eval.status.labelId})", CYAN_INFO, R.drawable.ic_info)
                    renderActiveTab()
                }
            }.onFailure { err ->
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Gagal menginspeksi $label: ${err.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            }
        }
    }

    private fun handleSafTargetDescriptorImport(uri: Uri) {
        loadingOverlay.show("Memverifikasi Target", "Memvalidasi .aftarget / .target.json...", 0.5f)
        executor.execute {
            runCatching {
                val raw = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: error("Gagal membaca file target descriptor.")
                if (SignedTargetPack.isZipContainer(raw)) {
                    val verified = SignedTargetPack.parseAndVerify(
                        packBytes = raw,
                        builtinTrustedFingerprints = trustStore.getBuiltinFingerprints(),
                        userPinnedFingerprints = trustStore.getUserPinnedFingerprints(),
                        requireValidSignature = true
                    )
                    val sig = verified.signatureReport
                    if (sig.trustLevel == PublisherTrustLevel.TRUSTED_BUILTIN ||
                        sig.trustLevel == PublisherTrustLevel.TRUSTED_USER_PINNED
                    ) {
                        val desc = targetRegistryStore.registerDescriptor(verified.descriptor)
                        historyStore.append(
                            action = "REGISTER_TARGET_PACK",
                            targetPackage = desc.packageName,
                            summary = "Mendaftarkan .aftarget terverifikasi ${desc.displayName} (${sig.trustLevel})",
                            outputSha256 = verified.archiveSha256
                        )
                        logLine("AFTARGET_REGISTERED: ${desc.packageName} trust=${sig.trustLevel}")
                        runOnUiThread {
                            loadingOverlay.dismiss()
                            if (TargetAuthorizationPolicy.isPatchAuthorized(desc.packageName, targetRegistryStore)) {
                                selectedTargetPkg = desc.packageName
                            }
                            showBanner("Paket .aftarget resmi ${desc.displayName} terdaftar!", EMERALD_OK, R.drawable.ic_check_circle)
                            refreshAllInspections()
                        }
                    } else {
                        runOnUiThread {
                            loadingOverlay.dismiss()
                            AlertDialog.Builder(this)
                                .setTitle("Setujui Penerbit Paket Target (.aftarget)?")
                                .setMessage(
                                    "Target: ${verified.descriptor.displayName} (${verified.descriptor.packageName})\n" +
                                        "Sidik Kunci Penerbit:\n${sig.publisherKeySha256}\n\n" +
                                        "Tanda tangan Ed25519 valid. Setujui penerbit & daftarkan target?"
                                )
                                .setPositiveButton("Setujui & Daftarkan") { _, _ ->
                                    executor.execute {
                                        trustStore.pinPublisherFingerprint(sig.publisherKeySha256)
                                        val desc = targetRegistryStore.registerDescriptor(verified.descriptor)
                                        historyStore.append("REGISTER_TARGET_PACK", desc.packageName, "Menyetujui .aftarget ${desc.displayName}", outputSha256 = verified.archiveSha256)
                                        runOnUiThread {
                                            if (TargetAuthorizationPolicy.isPatchAuthorized(desc.packageName, targetRegistryStore)) {
                                                selectedTargetPkg = desc.packageName
                                            }
                                            showBanner("Target ${desc.displayName} berhasil didaftarkan!", EMERALD_OK, R.drawable.ic_check_circle)
                                            refreshAllInspections()
                                        }
                                    }
                                }
                                .setNegativeButton("Batal", null)
                                .show()
                        }
                    }
                } else {
                    val desc = targetRegistryStore.importDescriptorJson(raw)
                    historyStore.append(
                        action = "REGISTER_TARGET",
                        targetPackage = desc.packageName,
                        summary = "Mendaftarkan ${desc.displayName} (${desc.authorizationBasis.name})"
                    )
                    logLine("TARGET_REGISTERED: ${desc.packageName} (${desc.displayName}, basis=${desc.authorizationBasis})")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        if (TargetAuthorizationPolicy.isPatchAuthorized(desc.packageName, targetRegistryStore)) {
                            selectedTargetPkg = desc.packageName
                        }
                        showBanner("Target ${desc.displayName} terdaftar di Target Registry!", EMERALD_OK, R.drawable.ic_check_circle)
                        refreshAllInspections()
                    }
                }
            }.onFailure { err ->
                logLine("TARGET_IMPORT_REJECTED: ${err.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Target ditolak: ${err.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            }
        }
    }

    private fun handleSafExternalApkInspect(uri: Uri) {
        loadingOverlay.show("Menginspeksi APK", "Membaca manifest & sinyal integritas secara offline...", 0.5f)
        executor.execute {
            val tmpApk = File(cacheDir, "inspect_external_${System.currentTimeMillis()}.apk")
            try {
                contentResolver.openInputStream(uri)?.use { input ->
                    tmpApk.outputStream().use { output -> input.copyTo(output) }
                } ?: error("Gagal membaca file APK.")
                val report = ApkInspector.inspectSingle(tmpApk)
                val signals = IntegritySignalScanner.scan(report)
                val eval = TargetEligibilityEvaluator.evaluate(
                    packageName = report.manifest.packageName,
                    targetVersionCode = report.manifest.versionCode,
                    targetAbis = report.allAbis,
                    descriptor = targetRegistryStore.findDescriptor(report.manifest.packageName),
                    detectedSignals = signals
                )
                lastEvaluatedTargetReport = eval
                lastEvaluatedTargetLabel = "${report.manifest.packageName} (v${report.manifest.versionName} • Offline APK)"
                logLine("INSPECT_APK ${report.manifest.packageName} -> status=${eval.status.name}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Inspeksi APK selesai: ${eval.status.name}", CYAN_INFO, R.drawable.ic_info)
                    renderActiveTab()
                }
            } catch (e: Exception) {
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Gagal menginspeksi APK: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            } finally {
                tmpApk.delete()
            }
        }
    }

    private fun handleSafAfmodImport(uri: Uri) {
        loadingOverlay.show("Memverifikasi Modul", "Memeriksa keaslian & integritas .afmod...", 0.5f)
        executor.execute {
            try {
                val rawBytes = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: error("Gagal membaca file modul.")
                val preview = AfmodParser.parseAndVerify(
                    afmodBytes = rawBytes,
                    builtinTrustedFingerprints = trustStore.getBuiltinFingerprints(),
                    userPinnedFingerprints = trustStore.getUserPinnedFingerprints(),
                    requireValidSignature = true
                )
                val m = preview.manifest
                val sig = preview.signatureReport
                if (sig.trustLevel == PublisherTrustLevel.TRUSTED_BUILTIN ||
                    sig.trustLevel == PublisherTrustLevel.TRUSTED_USER_PINNED
                ) {
                    registryStore.importAfmod(rawBytes, autoEnable = true, requireTrustedPublisher = true)
                    historyStore.append(
                        "IMPORT_AFMOD",
                        m.targetPackage,
                        "Menambahkan ${m.name} v${m.version}",
                        listOf(m.moduleId),
                        preview.archiveSha256
                    )
                    logLine("IMPORT_OK: ${m.moduleId} v${m.version} (${sig.trustLevel}) for ${m.targetPackage}")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        if (TargetAuthorizationPolicy.isPatchAuthorized(m.targetPackage, targetRegistryStore)) {
                            selectedTargetPkg = m.targetPackage
                        }
                        val targetLabel = targetShortName(m.targetPackage)
                        showBanner(
                            "${m.name} v${m.version} ditambahkan untuk $targetLabel! Buka tab Aplikasi untuk menerapkan.",
                            EMERALD_OK,
                            R.drawable.ic_check_circle
                        )
                        toast("Modul ${m.name} siap untuk $targetLabel")
                        renderActiveTab()
                    }
                } else {
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        AlertDialog.Builder(this)
                            .setTitle("Setujui Penerbit Modul Baru?")
                            .setMessage(
                                "Modul: ${m.name} v${m.version}\n" +
                                    "Sidik Kunci Penerbit:\n${sig.publisherKeySha256}\n\n" +
                                    "Tanda tangan valid, tetapi penerbit belum ada dalam daftar tepercaya. Setujui & impor?"
                            )
                            .setPositiveButton("Setujui & Impor") { _, _ ->
                                executor.execute {
                                    trustStore.pinPublisherFingerprint(sig.publisherKeySha256)
                                    registryStore.importAfmod(rawBytes, autoEnable = true, requireTrustedPublisher = true)
                                    historyStore.append("IMPORT_AFMOD", m.targetPackage, "Menyetujui & menambahkan ${m.name} v${m.version}", listOf(m.moduleId), preview.archiveSha256)
                                    logLine("PINNED_AND_IMPORTED: ${m.moduleId}")
                                    runOnUiThread {
                                        if (TargetAuthorizationPolicy.isPatchAuthorized(m.targetPackage, targetRegistryStore)) {
                                            selectedTargetPkg = m.targetPackage
                                        }
                                        showBanner("${m.name} v${m.version} berhasil diimpor!", EMERALD_OK, R.drawable.ic_check_circle)
                                        renderActiveTab()
                                    }
                                }
                            }
                            .setNegativeButton("Batal", null)
                            .show()
                    }
                }
            } catch (e: Exception) {
                logLine("IMPORT_REJECTED: ${e.javaClass.simpleName}: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    val msg = "File modul ditolak: ${e.message}"
                    showBanner(msg, ROSE_DANGER, R.drawable.ic_info)
                    toast("Modul tidak valid")
                }
            }
        }
    }

    private fun handleSafAfmodExport(uri: Uri) {
        val rec = pendingExportRecord ?: return
        pendingExportRecord = null
        executor.execute {
            runCatching {
                val bytes = registryStore.readRawAfmodBytes(rec)
                contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                logLine("EXPORT_AFMOD_OK: ${rec.moduleId} v${rec.version}")
                runOnUiThread {
                    showBanner("${rec.name} berhasil diekspor.", EMERALD_OK, R.drawable.ic_check_circle)
                    toast("Ekspor modul selesai")
                }
            }.onFailure {
                logLine("EXPORT_AFMOD_ERR: ${it.message}")
                runOnUiThread { showBanner("Gagal mengekspor modul.", ROSE_DANGER, R.drawable.ic_info) }
            }
        }
    }

    private fun handleSafDiagExport(uri: Uri) {
        executor.execute {
            runCatching {
                val fullReport = buildString {
                    appendLine("=== Asa Forge Diagnostics Export ===")
                    appendLine("Launcher: $packageName v$APP_VERSION | SHA-256: $launcherApkSha")
                    appendLine("Device: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | ABI: ${Build.SUPPORTED_ABIS.joinToString()}")
                    appendLine("Local Signer SHA-256: $localTargetSignerSha")
                    appendLine()
                    append(diagBuffer.toString())
                }
                contentResolver.openOutputStream(uri)?.use { it.write(fullReport.toByteArray(StandardCharsets.UTF_8)) }
                logLine("EXPORT_DIAG_OK")
                runOnUiThread {
                    showBanner("Log diagnostik berhasil diekspor.", EMERALD_OK, R.drawable.ic_check_circle)
                    toast("Log berhasil disimpan")
                }
            }.onFailure {
                logLine("EXPORT_DIAG_ERR: ${it.message}")
                runOnUiThread { showBanner("Gagal mengekspor log.", ROSE_DANGER, R.drawable.ic_info) }
            }
        }
    }

    // ==================== UI COMPONENTS & HELPERS ====================
    private fun showBanner(message: String, accentColor: Int, iconRes: Int) {
        statusBannerIcon.setImageResource(iconRes)
        statusBannerIcon.setColorFilter(accentColor)
        statusBannerText.text = message
        statusBannerBox.background = roundedBox(SURFACE_ELEVATED, accentColor, 13)
        statusBannerBox.visibility = View.VISIBLE
    }

    private fun toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

    private fun logLine(line: String) {
        Log.i(TAG, line)
        synchronized(diagBuffer) { diagBuffer.append(line).append('\n') }
        runOnUiThread {
            if (activeTab == NavTab.DIAGNOSTICS && showRawConsoleLog) renderActiveTab()
        }
    }

    private fun sectionHeader(title: String): TextView = TextView(this).apply {
        text = title
        textSize = 10.5f
        letterSpacing = 0.1f
        setTypeface(null, Typeface.BOLD)
        setTextColor(TEXT_MUTED)
        setPadding(dp(4), dp(4), 0, dp(8))
    }

    private fun makeCard(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(16), dp(15), dp(16), dp(15))
        background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 18)
        layoutParams = marginBottom(12)
    }

    private fun statusPill(label: String, fgColor: Int, bgColor: Int): TextView = TextView(this).apply {
        text = label
        textSize = 11f
        setTypeface(null, Typeface.BOLD)
        setTextColor(fgColor)
        setPadding(dp(10), dp(4), dp(10), dp(4))
        background = roundedBox(bgColor, bgColor, 20)
    }

    private fun primaryActionButton(label: String, iconRes: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(13), dp(16), dp(13))
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(VIOLET_PRIMARY, Color.parseColor("#7627E8"))
            ).apply { cornerRadius = dp(14).toFloat() }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4); bottomMargin = dp(6) }

            addView(tintedIcon(iconRes, TEXT_PRIMARY, 18).apply {
                layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                textSize = 13.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            setOnClickListener { onClick() }
        }

    private fun secondaryActionButton(label: String, iconRes: Int, accentColor: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 13)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }

            addView(tintedIcon(iconRes, accentColor, 17).apply {
                layoutParams = LinearLayout.LayoutParams(dp(17), dp(17)).apply { marginEnd = dp(8) }
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                textSize = 12.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(accentColor)
            })
            setOnClickListener { onClick() }
        }

    private fun iconChip(label: String, iconRes: Int, color: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(10), dp(7), dp(11), dp(7))
            background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 10)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }

            addView(tintedIcon(iconRes, color, 14).apply {
                layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply { marginEnd = dp(5) }
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                textSize = 11.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(color)
            })
            setOnClickListener { onClick() }
        }

    private fun infoRow(label: String, value: String): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, dp(5), 0, dp(5))
        addView(TextView(this@MainActivity).apply {
            text = label
            textSize = 12f
            setTextColor(TEXT_MUTED)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        addView(TextView(this@MainActivity).apply {
            text = value
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(TEXT_PRIMARY)
        })
    }

    private fun tintedIcon(resId: Int, color: Int, sizeDp: Int): ImageView = ImageView(this).apply {
        setImageResource(resId)
        setColorFilter(color)
        layoutParams = LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp))
    }

    private fun roundedBox(fillColor: Int, strokeColor: Int, radiusDp: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fillColor); setStroke(dp(1), strokeColor); cornerRadius = dp(radiusDp).toFloat()
        }

    private fun marginBottom(bottomDp: Int): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { bottomMargin = dp(bottomDp) }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}
