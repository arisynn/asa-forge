/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.text.Editable
import android.text.TextWatcher
import android.util.Log
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.inputmethod.EditorInfo
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import com.asaforge.core.inspector.ApkInspectionReportExporter
import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.InspectionExportFormat
import com.asaforge.core.model.AppliedApkEntryRecord
import com.asaforge.core.model.ConfidenceLevel
import com.asaforge.core.model.LocalityStatus
import com.asaforge.core.model.RiskLevel
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.OfflineLibraryStore
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.AuthorizationStatus
import com.asaforge.guard.policy.SignedTargetPack
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.policy.TargetEvaluationReport
import com.asaforge.guard.policy.TargetProfile
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.launcher.security.KeystorePassphraseVault
import com.asaforge.launcher.ui.AsaLoadingOverlay
import com.asaforge.launcher.ui.AsaSplashOverlay
import com.asaforge.launcher.ui.AsaThemePalette
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.registry.MatchedModuleEntry
import com.asaforge.module.registry.ModuleMatchState
import com.asaforge.module.registry.ModulePresetProfile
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
        private const val APP_VERSION = "2.2.4"
        private const val APP_VERSION_CODE = 222
        private const val REQ_IMPORT_AFMOD = 4001
        private const val REQ_EXPORT_AFMOD = 4002
        private const val REQ_EXPORT_DIAG = 4003
        private const val REQ_IMPORT_TARGET_DESC = 4004
        private const val REQ_IMPORT_EXTERNAL_APK = 4005
        private const val REQ_EXPORT_INSPECT_REPORT = 4006

        private const val STATE_ACTIVE_TAB = "state_active_tab"
        private const val STATE_SELECTED_PKG = "state_selected_pkg"
        private const val STATE_INSPECTING_PKG = "state_inspecting_pkg"
        private const val STATE_PENDING_INSTALL_PKG = "state_pending_install_pkg"

        internal const val BANNER_AUTO_DISMISS_MS = 3500L
        internal const val BANNER_ERROR_DISMISS_MS = 5000L
    }

    private enum class NavTab(val label: String, val iconRes: Int) {
        LIBRARY("Library", R.drawable.ic_nav_apps),
        MODULES("Modules", R.drawable.ic_nav_modules),
        HISTORY("History", R.drawable.ic_nav_history),
        SETTINGS("Settings", R.drawable.ic_nav_diagnostics)
    }

    private data class NavTabViews(val container: LinearLayout, val icon: ImageView, val label: TextView)

    private data class LauncherPatchOutcome(
        val packageName: String,
        val success: Boolean,
        val rolledBack: Boolean,
        val statusLabel: String,
        val targetApkNames: List<String>,
        val addedEntries: List<AppliedApkEntryRecord>,
        val replacedEntries: List<AppliedApkEntryRecord>,
        val removedEntries: List<String>,
        val signatureVerified: Boolean,
        val signatureSummary: String,
        val integrityVerified: Boolean,
        val integritySummary: String,
        val errorDiagnostics: String? = null
    )

    private val lastPatchOutcomeByPkg = LinkedHashMap<String, LauncherPatchOutcome>()

    private val executor = Executors.newSingleThreadExecutor()
    private lateinit var palette: AsaThemePalette
    private lateinit var signingManager: SigningManager
    private lateinit var trustStore: PublisherTrustStore
    private lateinit var targetRegistryStore: TargetRegistryStore
    private lateinit var registryStore: ModuleRegistryStore
    private lateinit var profileStore: ModuleProfileStore
    private lateinit var historyStore: InstallHistoryStore
    private lateinit var rollbackManager: ApkRollbackManager
    private lateinit var offlineLibraryStore: OfflineLibraryStore
    private lateinit var baselineVaultRoot: File

    private lateinit var rootFrame: FrameLayout
    private lateinit var loadingOverlay: AsaLoadingOverlay
    internal lateinit var statusBannerBox: LinearLayout
    private lateinit var statusBannerIcon: ImageView
    private lateinit var statusBannerText: TextView
    private lateinit var tabContentContainer: LinearLayout
    private lateinit var navTabViews: Map<NavTab, NavTabViews>

    private var libraryListContainer: LinearLayout? = null
    private var moduleListContainer: LinearLayout? = null

    private var activeTab: NavTab = NavTab.LIBRARY
    private var selectedLibraryPkg: String? = null
    private var inspectingLibraryPkg: String? = null
    private var pendingInstallAfterUninstallPkg: String? = null
    private var historyFocusPkg: String? = null
    private var librarySearchQuery: String = ""
    private var libraryFilter: LibraryFilter = LibraryFilter.ALL
    private var librarySort: LibrarySort = LibrarySort.COMPATIBLE_FIRST
    private var moduleSearchQuery: String = ""
    private var moduleFilterKey: String = "ALL"
    private var showTechnicalDetails: Boolean = false
    @Volatile
    private var hasCompletedInitialScan: Boolean = false
    private var backInvokedCallbackRegistered: Boolean = false
    private var backInvokedCallback: OnBackInvokedCallback? = null

    @Volatile
    private var libraryEntries: List<LibraryAppEntry> = emptyList()
    private var launcherApkSha: String = "..."
    private var localTargetSignerSha: String = "..."
    private var showRawConsoleLog: Boolean = false
    private val diagBuffer = StringBuilder("Asa Forge v$APP_VERSION (code $APP_VERSION_CODE) started.\n")

    @Volatile
    private var pendingExportRecord: RegisteredModuleRecord? = null

    @Volatile
    private var pendingInspectExport: Pair<LibraryAppEntry, InspectionExportFormat>? = null

    private val hideBannerRunnable = Runnable { dismissBannerAnimated() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) {
            savedInstanceState.getString(STATE_ACTIVE_TAB)?.let { saved ->
                runCatching { activeTab = NavTab.valueOf(saved) }
            }
            selectedLibraryPkg = savedInstanceState.getString(STATE_SELECTED_PKG)
            inspectingLibraryPkg = savedInstanceState.getString(STATE_INSPECTING_PKG)
            pendingInstallAfterUninstallPkg = savedInstanceState.getString(STATE_PENDING_INSTALL_PKG)
        }
        palette = AsaThemePalette.resolve(this)
        applySystemBarsAppearance()

        baselineVaultRoot = File(filesDir, "baselines")
        trustStore = PublisherTrustStore(File(filesDir, "trust/user_pinned_publishers.txt"))
        targetRegistryStore = TargetRegistryStore(File(filesDir, "targets"), includeBuiltins = true)
        registryStore = ModuleRegistryStore(File(filesDir, "registry"), trustStore)
        profileStore = ModuleProfileStore(File(filesDir, "profiles/module_profiles.json"))
        historyStore = InstallHistoryStore(File(filesDir, "history/install_history.json"))
        rollbackManager = ApkRollbackManager(File(filesDir, "rollback"))
        offlineLibraryStore = OfflineLibraryStore(File(filesDir, "offline_library"))
        librarySort = DeveloperModePrefs.getLibrarySort(this)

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
                        showBanner("Aplikasi berhasil dipasang.", palette.emeraldFg, R.drawable.ic_check_circle)
                        val pkg = selectedLibraryPkg
                        executor.execute {
                            if (pkg != null) {
                                savedOutputDirFor(pkg).deleteRecursively()
                                LibraryAppScanner.clearCacheFor(pkg)
                                historyStore.append(
                                    action = "INSTALL_SESSION",
                                    targetPackage = pkg,
                                    summary = "${displayNameForPkg(pkg)} terpasang"
                                )
                            }
                            refreshLibrary(deepPkg = pkg)
                        }
                    }
                    msg.contains("Waiting for user confirmation") -> {
                        loadingOverlay.dismiss()
                        showBanner("Konfirmasi pemasangan di dialog Android...", palette.infoFg, R.drawable.ic_download)
                    }
                    msg.contains("INSTALL_FAILED") -> {
                        loadingOverlay.dismiss()
                        val friendly = when {
                            msg.contains("UPDATE_INCOMPATIBLE") ->
                                "Tanda tangan berbeda — hapus versi lama dulu lalu pasang kembali."
                            msg.contains("ABORTED") ->
                                "Pemasangan dibatalkan."
                            else ->
                                "Pemasangan gagal. Lihat log di Settings > Developer Mode."
                        }
                        showBanner(friendly, palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                    }
                }
            }
        }

        rootFrame = FrameLayout(this).apply { setBackgroundColor(palette.bg) }
        loadingOverlay = AsaLoadingOverlay(this, rootFrame)

        val mainShell = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.bg)
            layoutParams = FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            )
        }

        // Clean Branded Top App Bar
        val headerRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(18), dp(14), dp(18), dp(10))
            setBackgroundColor(palette.bg)
        }
        headerRow.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_asa_forge_mark)
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(26)).apply { marginEnd = dp(10) }
            setOnClickListener { AsaSplashOverlay.attachAndPlay(this@MainActivity, rootFrame) }
        })
        val wmCol = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        wmCol.addView(ImageView(this).apply {
            setImageResource(R.drawable.ic_asa_forge_wordmark)
            scaleType = ImageView.ScaleType.FIT_START
            layoutParams = LinearLayout.LayoutParams(dp(136), dp(16))
        })
        wmCol.addView(TextView(this).apply {
            text = "v$APP_VERSION"
            textSize = 10.5f
            setTextColor(palette.textMuted)
            setPadding(0, dp(2), 0, 0)
        })
        headerRow.addView(wmCol)

        headerRow.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER
            background = roundedBox(palette.surfaceCard, palette.strokeSubtle, 12)
            layoutParams = LinearLayout.LayoutParams(dp(36), dp(36))
            addView(tintedIcon(R.drawable.ic_refresh, palette.textSecondary, 17))
            setOnClickListener {
                selectedLibraryPkg?.let { LibraryAppScanner.clearCacheFor(it) }
                refreshLibrary(deepPkg = selectedLibraryPkg)
                showBanner("Daftar aplikasi diperbarui.", palette.infoFg, R.drawable.ic_refresh, 2200L)
            }
        })
        mainShell.addView(headerRow)

        // Auto-Dismissible Status Banner (fades out automatically on timer)
        statusBannerIcon = tintedIcon(R.drawable.ic_check_circle, palette.emeraldFg, 16).apply {
            layoutParams = LinearLayout.LayoutParams(dp(17), dp(17)).apply { marginEnd = dp(9) }
        }
        statusBannerText = TextView(this).apply {
            textSize = 12f
            setTextColor(palette.textPrimary)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        }
        statusBannerBox = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(13), dp(9), dp(13), dp(9))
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
            setOnClickListener { dismissBannerImmediately() }
        }
        mainShell.addView(statusBannerBox)

        // Scrollable Content Area
        tabContentContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(2), dp(16), dp(24))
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

        // Bottom Navigation Dock: Library | Modules | History | Settings
        mainShell.addView(View(this).apply {
            setBackgroundColor(palette.strokeSubtle)
            layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
        })

        val navBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(palette.surfaceCard)
            setPadding(dp(10), dp(7), dp(10), dp(9))
        }
        val tabViewsMap = LinkedHashMap<NavTab, NavTabViews>()
        for (tab in NavTab.values()) {
            val iconIv = tintedIcon(tab.iconRes, palette.textMuted, 19)
            val labelTv = TextView(this).apply {
                text = tab.label
                textSize = 10.5f
                setTypeface(null, Typeface.BOLD)
                setPadding(0, dp(3), 0, 0)
            }
            val itemBox = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER
                setPadding(dp(6), dp(6), dp(6), dp(6))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginStart = dp(3)
                    marginEnd = dp(3)
                }
                addView(iconIv)
                addView(labelTv)
                setOnClickListener {
                    if (tab == NavTab.LIBRARY && activeTab == NavTab.LIBRARY) {
                        selectedLibraryPkg = null
                        inspectingLibraryPkg = null
                        showTechnicalDetails = false
                    }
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
        if (savedInstanceState == null) {
            AsaSplashOverlay.attachAndPlay(this, rootFrame)
        }

        executor.execute {
            localTargetSignerSha = signingManager.ensureKeystoreReady()
            val selfReport = runCatching {
                InstalledPackageHelper.findInstalledSplitSet(this, packageName)
                    ?.let { ApkInspector.inspectSplitSet(it) }
            }.getOrNull()
            launcherApkSha = selfReport?.splits?.firstOrNull()?.sha256 ?: "n/a"
            refreshLibrary(deepPkg = selectedLibraryPkg)
        }
        renderActiveTab()
    }

    @Suppress("DEPRECATION")
    private fun applySystemBarsAppearance() {
        window.statusBarColor = palette.bg
        window.navigationBarColor = palette.surfaceCard
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.decorView.post {
                val mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                val flags = if (palette.isDark) 0 else mask
                window.insetsController?.setSystemBarsAppearance(flags, mask)
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_ACTIVE_TAB, activeTab.name)
        selectedLibraryPkg?.let { outState.putString(STATE_SELECTED_PKG, it) }
        inspectingLibraryPkg?.let { outState.putString(STATE_INSPECTING_PKG, it) }
        pendingInstallAfterUninstallPkg?.let { outState.putString(STATE_PENDING_INSTALL_PKG, it) }
    }

    override fun onResume() {
        super.onResume()
        selectedLibraryPkg?.let { LibraryAppScanner.clearCacheFor(it) }
        refreshLibrary(deepPkg = selectedLibraryPkg)
        syncSystemBackCallback()
    }

    internal fun canNavigateBackInApp(): Boolean {
        if (activeTab == NavTab.LIBRARY) {
            return inspectingLibraryPkg != null ||
                selectedLibraryPkg != null ||
                librarySearchQuery.isNotEmpty() ||
                libraryFilter != LibraryFilter.ALL
        }
        return true
    }

    internal fun handleInAppBackNavigation(): Boolean {
        if (activeTab == NavTab.LIBRARY && inspectingLibraryPkg != null) {
            inspectingLibraryPkg = null
            renderActiveTab()
            return true
        }
        if (activeTab == NavTab.LIBRARY && selectedLibraryPkg != null) {
            selectedLibraryPkg = null
            showTechnicalDetails = false
            pendingInstallAfterUninstallPkg = null
            renderActiveTab()
            return true
        }
        if (activeTab == NavTab.LIBRARY && (librarySearchQuery.isNotEmpty() || libraryFilter != LibraryFilter.ALL)) {
            librarySearchQuery = ""
            libraryFilter = LibraryFilter.ALL
            renderActiveTab()
            return true
        }
        if (activeTab == NavTab.MODULES && (moduleSearchQuery.isNotEmpty() || moduleFilterKey != "ALL")) {
            moduleSearchQuery = ""
            moduleFilterKey = "ALL"
            renderActiveTab()
            return true
        }
        if (activeTab != NavTab.LIBRARY) {
            activeTab = NavTab.LIBRARY
            historyFocusPkg = null
            renderActiveTab()
            return true
        }
        return false
    }

    private fun syncSystemBackCallback() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val shouldIntercept = canNavigateBackInApp()
        if (shouldIntercept && !backInvokedCallbackRegistered) {
            val cb = backInvokedCallback ?: OnBackInvokedCallback {
                if (!handleInAppBackNavigation()) {
                    finish()
                }
            }.also { backInvokedCallback = it }
            runCatching {
                onBackInvokedDispatcher.registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                    cb
                )
                backInvokedCallbackRegistered = true
            }
        } else if (!shouldIntercept && backInvokedCallbackRegistered) {
            val cb = backInvokedCallback
            if (cb != null) {
                runCatching { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(cb) }
            }
            backInvokedCallbackRegistered = false
        }
    }

    @Deprecated("Standard Activity back handler")
    override fun onBackPressed() {
        if (handleInAppBackNavigation()) return
        @Suppress("DEPRECATION")
        super.onBackPressed()
    }

    override fun onDestroy() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && backInvokedCallbackRegistered) {
            backInvokedCallback?.let { cb ->
                runCatching { onBackInvokedDispatcher.unregisterOnBackInvokedCallback(cb) }
            }
            backInvokedCallbackRegistered = false
        }
        statusBannerBox.removeCallbacks(hideBannerRunnable)
        InstallResultReceiver.onStatusMessage = null
        loadingOverlay.dismiss()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun patchedOutputsRootDir(): File = File(filesDir, "patched_outputs")
    private fun savedOutputDirFor(pkg: String): File = File(patchedOutputsRootDir(), pkg)
    private fun targetMetaFor(pkg: String): TargetProfile = TargetAuthorizationPolicy.resolveProfile(pkg, targetRegistryStore)
    private fun displayNameForPkg(pkg: String): String =
        libraryEntries.firstOrNull { it.packageName == pkg }?.displayName
            ?: targetRegistryStore.findDescriptor(pkg)?.displayName
            ?: pkg.substringAfterLast('.')

    private fun refreshLibrary(deepPkg: String? = null) {
        executor.execute {
            runCatching {
                val devMode = DeveloperModePrefs.isDeveloperModeEnabled(this)
                val scanned = LibraryAppScanner.scanLibrary(
                    context = this,
                    targetRegistry = targetRegistryStore,
                    moduleRegistry = registryStore,
                    trustStore = trustStore,
                    offlineLibrary = offlineLibraryStore,
                    baselineVaultRoot = baselineVaultRoot,
                    localTargetSignerSha = localTargetSignerSha,
                    includeSandboxes = devMode,
                    deepInspectPackage = deepPkg,
                    patchedOutputsRoot = patchedOutputsRootDir()
                )
                libraryEntries = scanned
                hasCompletedInitialScan = true
                runOnUiThread {
                    val pendingPkg = pendingInstallAfterUninstallPkg
                    if (pendingPkg != null) {
                        val pendingEntry = scanned.firstOrNull { it.packageName == pendingPkg }
                        if (pendingEntry != null && !pendingEntry.isInstalled && pendingEntry.hasReadyPatchedOutput) {
                            pendingInstallAfterUninstallPkg = null
                            selectedLibraryPkg = pendingPkg
                            activeTab = NavTab.LIBRARY
                            showBanner(
                                "Versi asli dihapus — ketuk Install Hasil Patch untuk memasang ${pendingEntry.displayName}.",
                                palette.emeraldFg,
                                R.drawable.ic_check_circle,
                                4500L
                            )
                        }
                    }
                    renderActiveTab()
                }
            }.onFailure { err ->
                logLine("Library scan warning: ${err.message}")
            }
        }
    }

    private fun renderActiveTab() {
        for ((tab, views) in navTabViews) {
            val active = (tab == activeTab)
            val activeColor = if (palette.isDark) palette.textPrimary else palette.violetPrimary
            views.icon.setColorFilter(if (active) activeColor else palette.textMuted)
            views.label.setTextColor(if (active) activeColor else palette.textMuted)
            views.container.background = if (active) {
                roundedBox(palette.surfaceActive, if (palette.isDark) palette.violetPrimary else palette.surfaceActive, 13)
            } else {
                null
            }
        }

        libraryListContainer = null
        moduleListContainer = null
        tabContentContainer.removeAllViews()
        when (activeTab) {
            NavTab.LIBRARY -> renderLibraryTab()
            NavTab.MODULES -> renderModulesTab()
            NavTab.HISTORY -> renderHistoryTab()
            NavTab.SETTINGS -> renderSettingsTab()
        }
        syncSystemBackCallback()
    }

    // ==================== TAB 1: APPLICATION LIBRARY ====================
    private fun renderLibraryTab() {
        val inspectPkg = inspectingLibraryPkg
        if (inspectPkg != null) {
            val entry = libraryEntries.firstOrNull { it.packageName == inspectPkg }
            if (entry != null) {
                renderApkInspectorView(entry)
                return
            } else if (hasCompletedInitialScan) {
                inspectingLibraryPkg = null
            }
        }

        val detailPkg = selectedLibraryPkg
        if (detailPkg != null) {
            val entry = libraryEntries.firstOrNull { it.packageName == detailPkg }
            if (entry != null) {
                renderLibraryAppDetail(entry)
                return
            } else if (!hasCompletedInitialScan) {
                tabContentContainer.addView(makeCard().apply {
                    addView(TextView(this@MainActivity).apply {
                        text = "Memuat detail aplikasi..."
                        textSize = 13f
                        setTextColor(palette.textSecondary)
                    })
                })
                return
            } else {
                selectedLibraryPkg = null
            }
        }

        // Compact Header + Import APK
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(10)

            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                addView(TextView(this@MainActivity).apply {
                    text = "APPLICATION LIBRARY"
                    textSize = 11f
                    letterSpacing = 0.08f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.textMuted)
                })
                addView(TextView(this@MainActivity).apply {
                    val devTag = if (DeveloperModePrefs.isDeveloperModeEnabled(this@MainActivity)) " • Dev" else ""
                    text = "${libraryEntries.size} aplikasi$devTag"
                    textSize = 12f
                    setTextColor(palette.textSecondary)
                })
            })

            addView(primaryPillButton("Import APK", R.drawable.ic_plus_circle) {
                launchExternalApkImportPicker()
            })
        })

        // Clean Live Search Bar (updates list without losing keyboard focus)
        val clearBtn = TextView(this).apply {
            text = "✕"
            textSize = 13f
            setTextColor(palette.textMuted)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(6), dp(10), dp(6))
            visibility = if (librarySearchQuery.isNotEmpty()) View.VISIBLE else View.GONE
        }
        val searchBox = EditText(this).apply {
            hint = "Cari aplikasi..."
            setHintTextColor(palette.textMuted)
            setTextColor(palette.textPrimary)
            setText(librarySearchQuery)
            textSize = 13.5f
            isSingleLine = true
            imeOptions = EditorInfo.IME_ACTION_SEARCH
            background = null
            setPadding(dp(14), dp(10), dp(6), dp(10))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    val q = s?.toString()?.trim() ?: ""
                    if (q != librarySearchQuery) {
                        librarySearchQuery = q
                        clearBtn.visibility = if (q.isNotEmpty()) View.VISIBLE else View.GONE
                        populateLibraryList()
                        syncSystemBackCallback()
                    }
                }
            })
        }
        clearBtn.setOnClickListener { searchBox.setText("") }
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBox(palette.surfaceCard, palette.strokeSubtle, 13)
            layoutParams = marginBottom(9)
            addView(searchBox)
            addView(clearBtn)
        })

        // Clean Text-Only Filter & Sort Chips
        val filterScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = marginBottom(10)
        }
        val filterRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        filterRow.addView(filterChip("Urut: ${librarySort.label}", selected = false, accentText = palette.infoFg) {
            val allSorts = LibrarySort.values()
            librarySort = allSorts[(librarySort.ordinal + 1) % allSorts.size]
            DeveloperModePrefs.setLibrarySort(this, librarySort)
            renderActiveTab()
        })
        for (flt in LibraryFilter.values()) {
            filterRow.addView(filterChip(flt.label, selected = (libraryFilter == flt)) {
                libraryFilter = flt
                renderActiveTab()
            })
        }
        filterScroll.addView(filterRow)
        tabContentContainer.addView(filterScroll)

        // Dynamic List Container
        val listHost = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        libraryListContainer = listHost
        tabContentContainer.addView(listHost)
        populateLibraryList()
    }

    private fun populateLibraryList() {
        val host = libraryListContainer ?: return
        host.removeAllViews()

        val q = librarySearchQuery.lowercase()
        val filtered = libraryEntries.filter { e ->
            val matchFilter = when (libraryFilter) {
                LibraryFilter.ALL -> true
                LibraryFilter.COMPATIBLE -> e.evaluation.status == TargetStatus.SUPPORTED
                LibraryFilter.GAMES -> e.isGame
                LibraryFilter.HAS_MODULES -> e.matchSummary.totalCount > 0
                LibraryFilter.PATCHED -> e.isPatchedByAsaForge
                LibraryFilter.IMPORTED -> e.isImportedOffline
            }
            val matchSearch = q.isEmpty() ||
                e.displayName.lowercase().contains(q) ||
                e.packageName.lowercase().contains(q)
            matchFilter && matchSearch
        }

        val sorted = when (librarySort) {
            LibrarySort.COMPATIBLE_FIRST -> filtered.sortedWith(
                compareBy<LibraryAppEntry>(
                    { statusSortRank(it.evaluation.status) },
                    { -(it.matchSummary.activeCount * 10 + it.matchSummary.totalCount) },
                    { it.displayName.lowercase() }
                )
            )
            LibrarySort.RECENTLY_PATCHED -> filtered.sortedWith(
                compareBy<LibraryAppEntry>(
                    { if (it.isPatchedByAsaForge) 0 else 1 },
                    { -it.lastUpdatedMs },
                    { it.displayName.lowercase() }
                )
            )
            LibrarySort.NAME_AZ -> filtered.sortedBy { it.displayName.lowercase() }
        }

        if (sorted.isEmpty()) {
            host.addView(makeCard().apply {
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(20), dp(26), dp(20), dp(26))
                addView(tintedIcon(R.drawable.ic_nav_apps, palette.textMuted, 28).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply { bottomMargin = dp(10) }
                })
                addView(TextView(this@MainActivity).apply {
                    text = if (libraryEntries.isEmpty()) {
                        "Belum ada aplikasi di Library"
                    } else {
                        "Tidak ada aplikasi yang cocok"
                    }
                    textSize = 14f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.textPrimary)
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Ketuk Import APK untuk menambahkan file .apk, .apks, atau .xapk."
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setTextColor(palette.textMuted)
                    setPadding(0, dp(5), 0, dp(12))
                })
                addView(primaryActionButton("Import APK", R.drawable.ic_plus_circle) {
                    launchExternalApkImportPicker()
                })
            })
            return
        }

        for (entry in sorted) {
            host.addView(buildLibraryAppCard(entry))
        }
    }

    private fun buildLibraryAppCard(entry: LibraryAppEntry): LinearLayout = makeCard().apply {
        setPadding(dp(14), dp(12), dp(14), dp(12))
        layoutParams = marginBottom(9)

        addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL

            // Authentic App Icon Frame
            addView(FrameLayout(this@MainActivity).apply {
                background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 12)
                layoutParams = LinearLayout.LayoutParams(dp(44), dp(44)).apply { marginEnd = dp(12) }
                addView(ImageView(this@MainActivity).apply {
                    if (entry.icon != null) {
                        setImageDrawable(entry.icon)
                        scaleType = ImageView.ScaleType.FIT_CENTER
                        setPadding(dp(3), dp(3), dp(3), dp(3))
                    } else {
                        setImageResource(if (entry.splitCount > 1) R.drawable.ic_layers else R.drawable.ic_smartphone)
                        setColorFilter(palette.accentSoft)
                        setPadding(dp(10), dp(10), dp(10), dp(10))
                    }
                    layoutParams = FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT
                    )
                })
            })

            // Clean Name & Compact Metadata
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)

                addView(TextView(this@MainActivity).apply {
                    val tag = when {
                        entry.isBuiltInSandbox -> "  [Sandbox]"
                        !entry.isInstalled && entry.hasReadyPatchedOutput -> "  [Siap Pasang]"
                        !entry.isInstalled && entry.isImportedOffline -> "  [Imported]"
                        !entry.isInstalled && entry.hasCleanBaseline -> "  [Baseline]"
                        else -> ""
                    }
                    text = entry.displayName + tag
                    textSize = 14.5f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.textPrimary)
                    maxLines = 1
                })

                val parts = mutableListOf<String>()
                if (entry.versionName.isNotBlank()) parts += "v${entry.versionName}"
                if (entry.abis.isNotEmpty()) parts += entry.abis.sorted().joinToString("/")
                if (entry.splitCount > 1) parts += "${entry.splitCount} splits"
                addView(TextView(this@MainActivity).apply {
                    text = parts.joinToString(" • ").ifEmpty { entry.packageName }
                    textSize = 11.5f
                    setTextColor(palette.textSecondary)
                    setPadding(0, dp(2), 0, 0)
                    maxLines = 1
                })
            })
        })

        // Show only meaningful badges (keep ordinary unsupported apps visually quiet)
        val ms = entry.matchSummary
        val showTargetBadge = entry.evaluation.status != TargetStatus.UNSUPPORTED
        val hasModuleBadges = ms.totalCount > 0
        if (showTargetBadge || hasModuleBadges) {
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(0, dp(9), 0, 0)

                if (showTargetBadge) {
                    val (stFg, stBg) = colorsForTargetStatus(entry.evaluation.status)
                    addView(statusPill(entry.evaluation.status.labelId, stFg, stBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                }
                if (ms.activeCount > 0) {
                    addView(statusPill("${ms.activeCount} Active", palette.emeraldFg, palette.emeraldBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                }
                if (ms.updateAvailableCount > 0) {
                    addView(statusPill("${ms.updateAvailableCount} Update", palette.amberFg, palette.amberBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                } else if (ms.compatibleCount > 0) {
                    addView(statusPill("${ms.compatibleCount} Compatible", palette.infoFg, palette.infoBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                } else if (ms.totalCount > 0 && ms.activeCount == 0) {
                    val lbl = if (ms.incompatibleCount > 0) "${ms.incompatibleCount} Incompatible" else "${ms.blockedCount} Blocked"
                    addView(statusPill(lbl, palette.roseFg, palette.roseBg))
                }
            })
        }

        setOnClickListener {
            selectedLibraryPkg = entry.packageName
            historyFocusPkg = entry.packageName
            showTechnicalDetails = DeveloperModePrefs.isDeveloperModeEnabled(this@MainActivity) ||
                entry.evaluation.status == TargetStatus.TECHNICALLY_BLOCKED ||
                entry.evaluation.status == TargetStatus.POLICY_DENIED
            renderActiveTab()
            refreshLibrary(deepPkg = entry.packageName)
        }
    }

    // ==================== LIBRARY APP DETAIL ====================
    private fun renderLibraryAppDetail(entry: LibraryAppEntry) {
        val pkg = entry.packageName
        val eval = entry.evaluation
        val insp = entry.inspection
        val (stFg, stBg) = colorsForTargetStatus(eval.status)

        // Compact Top Navigation Bar
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(10)
            addView(filterChip("← Library", selected = false, accentText = palette.textPrimary) {
                selectedLibraryPkg = null
                showTechnicalDetails = false
                renderActiveTab()
            })
            addView(View(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
            })
            addView(iconChip("Perbarui", R.drawable.ic_refresh, palette.textSecondary) {
                LibraryAppScanner.clearCacheFor(pkg)
                refreshLibrary(deepPkg = pkg)
                showBanner("Memeriksa ulang ${entry.displayName}...", palette.infoFg, R.drawable.ic_refresh, 2200L)
            }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
        })

        // 1. App Identity & Clean Status Card
        tabContentContainer.addView(makeCard().apply {
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginBottom(10)

                addView(FrameLayout(this@MainActivity).apply {
                    background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 14)
                    layoutParams = LinearLayout.LayoutParams(dp(50), dp(50)).apply { marginEnd = dp(12) }
                    addView(ImageView(this@MainActivity).apply {
                        if (entry.icon != null) {
                            setImageDrawable(entry.icon)
                            setPadding(dp(4), dp(4), dp(4), dp(4))
                        } else {
                            setImageResource(if (entry.splitCount > 1) R.drawable.ic_layers else R.drawable.ic_smartphone)
                            setColorFilter(palette.accentSoft)
                            setPadding(dp(11), dp(11), dp(11), dp(11))
                        }
                        layoutParams = FrameLayout.LayoutParams(
                            FrameLayout.LayoutParams.MATCH_PARENT,
                            FrameLayout.LayoutParams.MATCH_PARENT
                        )
                    })
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    addView(TextView(this@MainActivity).apply {
                        text = entry.displayName
                        textSize = 17f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(palette.textPrimary)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = pkg
                        textSize = 11f
                        setTextColor(palette.textMuted)
                    })
                    val origin = when {
                        entry.isInstalled && entry.isImportedOffline -> "Terpasang + Paket Impor"
                        entry.isInstalled -> "Terpasang"
                        entry.hasReadyPatchedOutput -> "Siap Dipasang (Hasil Patch)"
                        entry.isImportedOffline -> "Paket Impor (${entry.sourceFormat})"
                        entry.hasCleanBaseline -> "Baseline Tersimpan"
                        else -> "Paket (${entry.sourceFormat})"
                    }
                    val verShort = if (entry.versionName.isNotBlank()) "v${entry.versionName}" else "v?"
                    val splitShort = if (entry.splitCount > 1) "${entry.splitCount} splits" else "1 APK"
                    addView(TextView(this@MainActivity).apply {
                        text = "$verShort • $splitShort • $origin"
                        textSize = 11.5f
                        setTextColor(palette.textSecondary)
                        setPadding(0, dp(2), 0, 0)
                    })
                })
            })

            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginBottom(6)
                addView(statusPill(eval.status.labelId, stFg, stBg))
                addView(View(this@MainActivity).apply {
                    layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
                })
                addView(TextView(this@MainActivity).apply {
                    text = if (showTechnicalDetails) "Sembunyikan Detail" else "Detail Teknis"
                    textSize = 11.5f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.violetPrimary)
                    setPadding(dp(8), dp(4), dp(2), dp(4))
                    setOnClickListener {
                        showTechnicalDetails = !showTechnicalDetails
                        renderActiveTab()
                    }
                })
            })

            if (eval.status != TargetStatus.SUPPORTED || showTechnicalDetails) {
                addView(TextView(this@MainActivity).apply {
                    text = eval.primaryReason
                    textSize = 11.5f
                    setTextColor(palette.textSecondary)
                    setPadding(0, dp(2), 0, dp(4))
                })
            }

            if (showTechnicalDetails) {
                val verLabel = if (entry.versionName.isNotBlank()) "${entry.versionName} (${entry.versionCode})" else "N/A"
                val abiLabel = if (entry.abis.isEmpty()) "noarch" else entry.abis.sorted().joinToString(", ")
                val splitComplete = insp?.splits?.any { it.isBase } ?: true
                val signerShort = insp?.signing?.signerCertSha256?.take(20)?.plus("...") ?: "Menunggu..."
                addView(View(this@MainActivity).apply {
                    setBackgroundColor(palette.strokeSubtle)
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)).apply {
                        topMargin = dp(6)
                        bottomMargin = dp(6)
                    }
                })
                addView(infoRow("Versi", verLabel))
                addView(infoRow("ABI", abiLabel))
                addView(infoRow("Split", "${entry.splitCount} APK (${if (splitComplete) "lengkap" else "tidak lengkap"})"))
                addView(infoRow("Signer", signerShort))
                addView(infoRow("Baseline", if (entry.hasCleanBaseline) "Tersimpan" else "Belum ada"))
                val rtText = if (eval.runtimeTested) "diuji" else "belum diuji"
                addView(infoRow("Kebijakan", eval.policy.decision.name))
                addView(infoRow("Otorisasi", formatAuthorizationLabel(eval)))
                addView(infoRow("Teknis", "${eval.technical.status.name} ($rtText)"))
                if (eval.protectionIndications.isNotEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Indikasi (non-blokir): " + eval.protectionIndications.joinToString(", ") { it.code }
                        textSize = 10.5f
                        setTextColor(palette.infoFg)
                        setPadding(0, dp(5), 0, 0)
                    })
                }
                if (eval.verifiedBarriers.isNotEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Penghalang: " + eval.verifiedBarriers.joinToString(", ") { "${it.code} (${it.stage.name})" }
                        textSize = 10.5f
                        setTextColor(palette.roseFg)
                        setPadding(0, dp(4), 0, 0)
                    })
                }
            }

            if (eval.status == TargetStatus.UNSUPPORTED) {
                addView(secondaryActionButton(
                    label = "Impor Target (.aftarget / .target.json)",
                    iconRes = R.drawable.ic_plus_circle,
                    accentColor = palette.violetPrimary
                ) {
                    launchTargetDescriptorPicker()
                })
            }

            addView(secondaryActionButton(
                label = "Inspeksi APK & Ekspor (.md / .txt)",
                iconRes = R.drawable.ic_info,
                accentColor = palette.infoFg
            ) {
                openApkInspectorFor(entry)
            })
        })

        // 2. Modules Card
        val matches = entry.matchSummary.matches
        tabContentContainer.addView(sectionHeader("MODUL (${matches.size})"))
        tabContentContainer.addView(makeCard().apply {
            if (matches.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada modul untuk ${entry.displayName}."
                    textSize = 12.5f
                    setTextColor(palette.textMuted)
                    setPadding(0, dp(2), 0, dp(8))
                })
            } else {
                for (m in matches) {
                    addView(buildMatchedModuleRow(m))
                }
            }

            val allTargetRecs = registryStore.listRecords().filter { it.targetPackage == pkg }
            val enabledMap = allTargetRecs.filter { it.enabled }.associate { it.moduleId to it.versionCode }
            val savedProfiles = profileStore.listForTarget(pkg)
            if (allTargetRecs.isNotEmpty()) {
                val presetScroll = HorizontalScrollView(this@MainActivity).apply {
                    isHorizontalScrollBarEnabled = false
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(6); bottomMargin = dp(4) }
                }
                val presetRow = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.HORIZONTAL }
                presetRow.addView(filterChip("+ Preset", selected = false, accentText = palette.violetPrimary) {
                    promptSavePresetProfile(pkg, enabledMap)
                })
                for (prof in savedProfiles) {
                    presetRow.addView(filterChip(prof.name, selected = false, accentText = palette.infoFg) {
                        applyPresetProfile(prof)
                    }.apply {
                        setOnLongClickListener {
                            profileStore.deleteProfile(prof.profileId)
                            showBanner("Preset '${prof.name}' dihapus.", palette.textSecondary, R.drawable.ic_trash, 2500L)
                            renderActiveTab()
                            true
                        }
                    })
                }
                presetScroll.addView(presetRow)
                addView(presetScroll)
            }

            addView(secondaryActionButton(
                label = "Impor Modul (.afmod)",
                iconRes = R.drawable.ic_plus_circle,
                accentColor = palette.violetPrimary
            ) {
                launchAfmodPicker()
            })
        })

        // 3. Actions Card
        val enabledRecs = registryStore.listRecords().filter { it.targetPackage == pkg && it.enabled }
        val deployedVersions = insp?.deployedModuleVersions ?: emptyMap()
        val updatableRecs = enabledRecs.filter { rec ->
            val depVc = deployedVersions[rec.moduleId] ?: 0
            depVc > 0 && rec.versionCode > depVc
        }
        val savedSignedDir = File(savedOutputDirFor(pkg), "signed")
        val hasSavedReady = File(savedSignedDir, "base.apk").exists()
        val hasSourceToPatch = entry.isInstalled || entry.isImportedOffline || entry.hasCleanBaseline
        val signerMatchesLocal = insp?.signing?.signerCertSha256.equals(localTargetSignerSha, ignoreCase = true)

        // Offline Module Updater Card (when local registry has newer .afmod version than deployed APK)
        if (updatableRecs.isNotEmpty() && eval.canPatch && hasSourceToPatch) {
            tabContentContainer.addView(sectionHeader("UPDATER MODUL LOKAL"))
            tabContentContainer.addView(makeCard().apply {
                addView(statusPill("Update Tersedia (${updatableRecs.size})", palette.emeraldFg, palette.emeraldBg).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(6) }
                })
                for (rec in updatableRecs) {
                    val oldVc = deployedVersions[rec.moduleId] ?: 0
                    addView(TextView(this@MainActivity).apply {
                        text = "• ${rec.name}: vc$oldVc → v${rec.version} (vc${rec.versionCode})"
                        textSize = 12f
                        setTextColor(palette.textPrimary)
                        setPadding(0, dp(2), 0, dp(2))
                    })
                }
                addView(TextView(this@MainActivity).apply {
                    text = "Versi modul terbaru sudah tersedia di penyimpanan lokal. Patch ulang untuk menerapkan pembaruan."
                    textSize = 11f
                    setTextColor(palette.textSecondary)
                    setPadding(0, dp(4), 0, dp(8))
                })
                addView(primaryActionButton(
                    label = "Update & Patch Ulang (${enabledRecs.size} Modul)",
                    iconRes = R.drawable.ic_refresh
                ) {
                    runPatchForTarget(pkg)
                })
            })
        }

        // 3a. Pre-Patch Plan & Verification Summary (Before Patching)
        val enabledMatchIds = enabledRecs.map { it.moduleId to it.versionCode }.toSet()
        val enabledMatches = matches.filter { (it.record.moduleId to it.record.versionCode) in enabledMatchIds }
        val plannedAdded = enabledMatches.flatMap { it.addEntries }
        val plannedReplaced = enabledMatches.flatMap { it.replaceEntries }
        val plannedRemoved = enabledMatches.flatMap { it.removeEntrySpecs }
        val baselineApkNames = insp?.splits?.map { it.fileName }?.ifEmpty { listOf("base.apk") } ?: listOf("base.apk")
        val latestOutcome = lastPatchOutcomeByPkg[pkg]

        if (enabledRecs.isNotEmpty()) {
            tabContentContainer.addView(sectionHeader("RENCANA PATCH & VERIFIKASI (PRE-PATCH)"))
            tabContentContainer.addView(makeCard().apply {
                val preStatus = when {
                    latestOutcome != null && !latestOutcome.success -> "Patch Gagal (Rollback Aman)"
                    hasSavedReady -> "Hasil Patch Tersedia (Siap Dipasang)"
                    eval.canPatch && hasSourceToPatch -> "Siap Dipatch (${enabledRecs.size} Modul)"
                    else -> "Terblokir (${eval.status.labelId})"
                }
                val (psFg, psBg) = when {
                    latestOutcome != null && !latestOutcome.success -> palette.roseFg to palette.roseBg
                    hasSavedReady || (eval.canPatch && hasSourceToPatch) -> palette.emeraldFg to palette.emeraldBg
                    else -> palette.amberFg to palette.amberBg
                }
                addView(statusPill("Patch Status: $preStatus", psFg, psBg).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(8) }
                })
                addView(infoRow("Target APK", baselineApkNames.joinToString(", ")))
                val baseSigOk = insp?.signing?.verified == true
                val sigSchemes = buildList {
                    if (insp?.signing?.v1Scheme == true) add("v1")
                    if (insp?.signing?.v2Scheme == true) add("v2")
                    if (insp?.signing?.v3Scheme == true) add("v3")
                }.joinToString("/").ifEmpty { "n/a" }
                addView(
                    infoRow(
                        "Signature Verification",
                        if (baseSigOk) "Baseline Valid ($sigSchemes) • Ed25519 Modul OK" else "Re-sign dengan Kunci Asa Forge"
                    )
                )
                addView(infoRow("Integrity Verification", "SHA-256 & 16KB ELF / DEX4B diverifikasi saat patch"))
                addView(infoRow("Files Added", "${plannedAdded.size} file"))
                for (item in plannedAdded.take(6)) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  + [${item.targetApk}] → ${item.destinationPath}"
                        textSize = 10.5f
                        setTextColor(palette.emeraldFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                if (plannedAdded.size > 6) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  ... +${plannedAdded.size - 6} file ditambahkan lainnya"
                        textSize = 10f
                        setTextColor(palette.textMuted)
                    })
                }
                addView(infoRow("Files Replaced", "${plannedReplaced.size} file"))
                for (item in plannedReplaced.take(6)) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  ↻ [${item.targetApk}] → ${item.destinationPath}"
                        textSize = 10.5f
                        setTextColor(palette.infoFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                if (plannedReplaced.size > 6) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  ... +${plannedReplaced.size - 6} file diganti lainnya"
                        textSize = 10f
                        setTextColor(palette.textMuted)
                    })
                }
                addView(infoRow("Files Removed", "${plannedRemoved.size} file"))
                for (item in plannedRemoved.take(6)) {
                    val targetLbl = item.targetApk ?: "base/splits"
                    addView(TextView(this@MainActivity).apply {
                        text = "  − [$targetLbl] → ${item.destinationPath}"
                        textSize = 10.5f
                        setTextColor(palette.amberFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                if (plannedRemoved.size > 6) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  ... +${plannedRemoved.size - 6} file dihapus lainnya"
                        textSize = 10f
                        setTextColor(palette.textMuted)
                    })
                }
            })
        }

        // 3b. Post-Patch Result & Error Diagnostics Card (After Patching or On Failure/Rollback)
        val diskPostOutcome = if (latestOutcome == null && hasSavedReady) {
            runCatching {
                val savedSplits = SplitApkManager.resolveFromDirectory(savedSignedDir)
                val pm = ApkInspector.readPatchManifest(savedSplits.baseApk)
                val hv = ApkInspector.verifyPatchedPayloadHashes(savedSplits)
                val sig = ApkInspector.verifySigning(savedSplits.baseApk)
                val schemes = buildList {
                    if (sig.v1Scheme) add("v1")
                    if (sig.v2Scheme) add("v2")
                    if (sig.v3Scheme) add("v3")
                }.joinToString("/").ifEmpty { "n/a" }
                LauncherPatchOutcome(
                    packageName = pkg,
                    success = sig.verified && hv.allMatched,
                    rolledBack = false,
                    statusLabel = if (sig.verified && hv.allMatched) "PATCH_SUCCESS" else "VERIFY_WARNING",
                    targetApkNames = savedSplits.allApks.map { it.name },
                    addedEntries = pm?.addedEntries ?: emptyList(),
                    replacedEntries = pm?.replacedEntries ?: emptyList(),
                    removedEntries = pm?.removedEntries ?: emptyList(),
                    signatureVerified = sig.verified,
                    signatureSummary = if (sig.verified) "Verified ($schemes) • ${sig.signerCertSha256?.take(17) ?: "ok"}..." else "Failed: ${sig.errors.joinToString("; ")}",
                    integrityVerified = hv.allMatched,
                    integritySummary = if (hv.allMatched) "INTEGRITY_OK (${hv.matchedCount}/${hv.totalChecked} SHA-256)" else "INTEGRITY_MISMATCH (${hv.matchedCount}/${hv.totalChecked})",
                    errorDiagnostics = if (!sig.verified || !hv.allMatched) {
                        "SigErrors=${sig.errors}; Missing=${hv.missingEntries}; Mismatched=${hv.mismatchedEntries}"
                    } else null
                )
            }.getOrNull()
        } else null

        val postOutcome = latestOutcome ?: diskPostOutcome
        if (postOutcome != null) {
            tabContentContainer.addView(sectionHeader("HASIL PATCH & DIAGNOSTIK (POST-PATCH)"))
            tabContentContainer.addView(makeCard().apply {
                val (stFg, stBg) = if (postOutcome.success) palette.emeraldFg to palette.emeraldBg else palette.roseFg to palette.roseBg
                val statusText = if (postOutcome.rolledBack) "${postOutcome.statusLabel} • ROLLBACK AMAN" else postOutcome.statusLabel
                addView(statusPill("Patch Status: $statusText", stFg, stBg).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = dp(8) }
                })
                addView(infoRow("Target APK", postOutcome.targetApkNames.joinToString(", ").ifEmpty { "base.apk" }))
                addView(infoRow("Signature Verification", postOutcome.signatureSummary))
                addView(infoRow("Integrity Verification", postOutcome.integritySummary))
                addView(infoRow("Files Added", "${postOutcome.addedEntries.size} file"))
                for (rec in postOutcome.addedEntries.take(8)) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  + [${rec.targetApk}] → ${rec.destinationPath} (${ApkInspectionReportExporter.formatBytes(rec.sizeBytes)})"
                        textSize = 10.5f
                        setTextColor(palette.emeraldFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                addView(infoRow("Files Replaced", "${postOutcome.replacedEntries.size} file"))
                for (rec in postOutcome.replacedEntries.take(8)) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  ↻ [${rec.targetApk}] → ${rec.destinationPath} (${ApkInspectionReportExporter.formatBytes(rec.sizeBytes)})"
                        textSize = 10.5f
                        setTextColor(palette.infoFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                addView(infoRow("Files Removed", "${postOutcome.removedEntries.size} file"))
                for (rem in postOutcome.removedEntries.take(8)) {
                    addView(TextView(this@MainActivity).apply {
                        text = "  − $rem"
                        textSize = 10.5f
                        setTextColor(palette.amberFg)
                        setPadding(0, dp(1), 0, 0)
                    })
                }
                if (!postOutcome.errorDiagnostics.isNullOrBlank()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Error Diagnostics:\n${postOutcome.errorDiagnostics}" +
                            if (postOutcome.rolledBack) "\nRollback otomatis aktif: output APK sebelumnya tetap aman." else ""
                        textSize = 11f
                        typeface = Typeface.MONOSPACE
                        setTextColor(palette.roseFg)
                        setPadding(dp(10), dp(8), dp(10), dp(8))
                        background = roundedBox(palette.roseBg, palette.strokeSubtle, 10)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(8) }
                    })
                }
            })
        }

        tabContentContainer.addView(sectionHeader("AKSI"))
        tabContentContainer.addView(makeCard().apply {
            if (eval.canPatch && hasSourceToPatch && enabledRecs.isNotEmpty()) {
                addView(primaryActionButton(
                    label = "Patch & Sign (${enabledRecs.size} Modul)",
                    iconRes = R.drawable.ic_spark_forge
                ) {
                    runPatchForTarget(pkg)
                })
            } else if (!eval.canPatch) {
                addView(TextView(this@MainActivity).apply {
                    text = "Patch & Sign tidak tersedia untuk status ${eval.status.labelId}."
                    textSize = 11.5f
                    setTextColor(palette.amberFg)
                    setPadding(0, dp(2), 0, dp(6))
                })
            } else if (enabledRecs.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Aktifkan minimal 1 modul untuk memulai Patch & Sign."
                    textSize = 11.5f
                    setTextColor(palette.textSecondary)
                    setPadding(0, dp(2), 0, dp(6))
                })
            }

            val nativeSigCheckHint = eval.protectionIndications.firstOrNull {
                it.code == "NATIVE_SIGNATURE_CHECK_INDICATION"
            }
            if (nativeSigCheckHint != null) {
                addView(TextView(this@MainActivity).apply {
                    text = "Catatan inspeksi: ${nativeSigCheckHint.summary}"
                    textSize = 11.5f
                    setTextColor(palette.amberFg)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    background = roundedBox(palette.amberBg, palette.strokeSubtle, 10)
                    layoutParams = marginBottom(8)
                })
            }

            if (hasSavedReady) {
                val needsUninstallFirst = entry.isInstalled && !signerMatchesLocal
                if (needsUninstallFirst) {
                    addView(secondaryActionButton(
                        label = "Langkah 1: Hapus Versi Asli",
                        iconRes = R.drawable.ic_trash,
                        accentColor = palette.roseFg
                    ) {
                        pendingInstallAfterUninstallPkg = pkg
                        launchUninstall(pkg)
                    })
                }
                addView(primaryActionButton(
                    label = if (needsUninstallFirst) "Langkah 2: Install Hasil Patch" else "Install Hasil Patch",
                    iconRes = R.drawable.ic_download
                ) {
                    pendingInstallAfterUninstallPkg = null
                    runInstallSaved(pkg)
                })
                if (!entry.isInstalled) {
                    addView(secondaryActionButton(
                        label = "Hapus Hasil Patch",
                        iconRes = R.drawable.ic_trash,
                        accentColor = palette.textSecondary
                    ) {
                        savedOutputDirFor(pkg).deleteRecursively()
                        LibraryAppScanner.clearCacheFor(pkg)
                        pendingInstallAfterUninstallPkg = null
                        if (!entry.isImportedOffline && !entry.hasCleanBaseline) selectedLibraryPkg = null
                        showBanner("Hasil patch ${entry.displayName} dihapus.", palette.textSecondary, R.drawable.ic_trash)
                        refreshLibrary(deepPkg = selectedLibraryPkg)
                    })
                }
            }

            if (entry.isInstalled) {
                val launchIntent = packageManager.getLaunchIntentForPackage(pkg)
                if (launchIntent != null) {
                    addView(secondaryActionButton(
                        label = "Buka ${entry.displayName}",
                        iconRes = R.drawable.ic_spark_forge,
                        accentColor = palette.emeraldFg
                    ) {
                        startActivity(launchIntent)
                    })
                }
                if (entry.isPatchedByAsaForge || hasSavedReady) {
                    addView(secondaryActionButton(
                        label = "Verifikasi Hash Integritas (SHA-256)",
                        iconRes = R.drawable.ic_check_circle,
                        accentColor = palette.infoFg
                    ) {
                        runVerifyPayloadIntegrity(entry)
                    })
                }
                if (entry.isPatchedByAsaForge && entry.hasCleanBaseline) {
                    addView(secondaryActionButton(
                        label = "Gagal dibuka? Pulihkan Versi Asli",
                        iconRes = R.drawable.ic_rotate_ccw,
                        accentColor = palette.amberFg
                    ) {
                        confirmCleanBaselineRestore(pkg)
                    })
                }
                addView(secondaryActionButton(
                    label = "Hapus Aplikasi",
                    iconRes = R.drawable.ic_trash,
                    accentColor = palette.roseFg
                ) {
                    launchUninstall(pkg)
                })
            }

            if (entry.isImportedOffline) {
                addView(secondaryActionButton(
                    label = "Hapus Paket Impor",
                    iconRes = R.drawable.ic_trash,
                    accentColor = palette.textSecondary
                ) {
                    offlineLibraryStore.removeEntry(pkg)
                    LibraryAppScanner.clearCacheFor(pkg)
                    if (!entry.isInstalled) selectedLibraryPkg = null
                    showBanner("Paket impor ${entry.displayName} dihapus.", palette.textSecondary, R.drawable.ic_trash)
                    refreshLibrary(deepPkg = selectedLibraryPkg)
                })
            }
        })
    }

    private fun runVerifyPayloadIntegrity(entry: LibraryAppEntry) {
        val pkg = entry.packageName
        loadingOverlay.show(
            title = "Memverifikasi Hash Integritas",
            subtitle = "Menghitung SHA-256 payload pada ${entry.displayName}...",
            progressFraction = 0.55f
        )
        executor.execute {
            val res = runCatching {
                val installedSplit = if (entry.isInstalled && entry.isPatchedByAsaForge) {
                    InstalledPackageHelper.findInstalledSplitSet(this, pkg)
                } else null
                val candidateSplitSet = installedSplit
                    ?: File(savedOutputDirFor(pkg), "signed").takeIf { File(it, "base.apk").exists() }
                        ?.let { SplitApkManager.resolveFromDirectory(it) }
                    ?: error("APK hasil patch tidak ditemukan untuk $pkg.")
                val candidateBase = candidateSplitSet.baseApk
                val manifest = ApkInspector.readPatchManifest(candidateBase)
                val hashResult = ApkInspector.verifyPatchedPayloadHashes(candidateSplitSet)
                Triple(candidateBase, manifest, hashResult)
            }
            runOnUiThread {
                loadingOverlay.dismiss()
                res.onSuccess { (apkFile, manifest, hv) ->
                    val msg = buildString {
                        appendLine("File: ${apkFile.name}")
                        if (!hv.hasManifest || manifest == null) {
                            appendLine("Status: patch-manifest.json tidak ditemukan (hasil patch versi lama).")
                            appendLine("Patch ulang dengan Asa Forge v$APP_VERSION untuk menyertakan manifest hash SHA-256.")
                        } else {
                            val status = if (hv.allMatched) "INTEGRITY_OK" else "INTEGRITY_MISMATCH"
                            appendLine("Status: $status (${hv.matchedCount}/${hv.totalChecked} file cocok)")
                            appendLine("Waktu Patch: ${manifest.patchedAtUtc}")
                            appendLine("Validasi: 16KB=${manifest.elf16KbVerified}, DEX4B=${manifest.dexAligned4B}, Collision=${manifest.hostCollisionChecked}")
                            appendLine("Konfig Diagnostik: ${if (manifest.hasDiagnosticsConfig) "Ada" else "Tidak ada"}")
                            if (manifest.moduleSignatures.isNotEmpty()) {
                                appendLine("\nTanda Tangan Modul:")
                                for (ms in manifest.moduleSignatures) {
                                    appendLine("• ${ms.moduleId} v${ms.version} (vc${ms.versionCode}) [${ms.publisherTrustLevel}]")
                                }
                            }
                            if (manifest.addedEntries.isNotEmpty()) {
                                appendLine("\nFiles Added (${manifest.addedEntries.size}):")
                                for (add in manifest.addedEntries) {
                                    appendLine("• [${add.targetApk}] → ${add.destinationPath}")
                                }
                            }
                            if (manifest.replacedEntries.isNotEmpty()) {
                                appendLine("\nFiles Replaced (${manifest.replacedEntries.size}):")
                                for (rep in manifest.replacedEntries) {
                                    appendLine("• [${rep.targetApk}] → ${rep.destinationPath}")
                                }
                            }
                            if (manifest.removedEntries.isNotEmpty()) {
                                appendLine("\nFiles Removed (${manifest.removedEntries.size}):")
                                for (rem in manifest.removedEntries) {
                                    appendLine("• $rem")
                                }
                            }
                            if (hv.missingEntries.isNotEmpty()) {
                                appendLine("\nFile Hilang: ${hv.missingEntries.joinToString(", ")}")
                            }
                            if (hv.mismatchedEntries.isNotEmpty()) {
                                appendLine("\nHash Tidak Cocok: ${hv.mismatchedEntries.joinToString(", ")}")
                            }
                        }
                    }.trim()
                    showBanner(
                        if (hv.allMatched) "Integritas Hash OK (${hv.matchedCount}/${hv.totalChecked} file)"
                        else "Cek Integritas selesai — lihat detail.",
                        if (hv.allMatched) palette.emeraldFg else palette.amberFg,
                        if (hv.allMatched) R.drawable.ic_check_circle else R.drawable.ic_info
                    )
                    AlertDialog.Builder(this)
                        .setTitle("Verifikasi Integritas Hash")
                        .setMessage(msg)
                        .setPositiveButton("Tutup", null)
                        .show()
                }.onFailure { err ->
                    showBanner("Verifikasi gagal: ${err.message}", palette.roseFg, R.drawable.ic_info)
                }
            }
        }
    }

    private fun openApkInspectorFor(entry: LibraryAppEntry) {
        inspectingLibraryPkg = entry.packageName
        if (entry.inspection != null) {
            renderActiveTab()
            return
        }
        loadingOverlay.show(
            title = "Menginspeksi ${entry.displayName}",
            subtitle = "Membaca manifest, tanda tangan, DEX, dan native library...",
            progressFraction = 0.5f
        )
        executor.execute {
            val devMode = DeveloperModePrefs.isDeveloperModeEnabled(this)
            runCatching {
                val scanned = LibraryAppScanner.scanLibrary(
                    context = this,
                    targetRegistry = targetRegistryStore,
                    moduleRegistry = registryStore,
                    trustStore = trustStore,
                    offlineLibrary = offlineLibraryStore,
                    baselineVaultRoot = baselineVaultRoot,
                    localTargetSignerSha = localTargetSignerSha,
                    includeSandboxes = devMode,
                    deepInspectPackage = entry.packageName,
                    patchedOutputsRoot = patchedOutputsRootDir()
                )
                libraryEntries = scanned
            }.onFailure { err ->
                logLine("APK inspect error: ${err.message}")
            }
            runOnUiThread {
                loadingOverlay.dismiss()
                renderActiveTab()
            }
        }
    }

    // ==================== BUILT-IN APK INSPECTOR & EXPORT (.MD / .TXT) ====================
    private fun renderApkInspectorView(entry: LibraryAppEntry) {
        val insp = entry.inspection
        val eval = entry.evaluation

        // Top Bar: Back + Export .md & .txt
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(10)

            addView(filterChip("← Kembali", selected = false, accentText = palette.textPrimary) {
                inspectingLibraryPkg = null
                renderActiveTab()
            })
            addView(View(this@MainActivity).apply {
                layoutParams = LinearLayout.LayoutParams(0, 1, 1f)
            })
            if (insp != null) {
                addView(iconChip(".txt", R.drawable.ic_upload, palette.textSecondary) {
                    launchInspectReportExport(entry, InspectionExportFormat.TEXT)
                })
                addView(primaryPillButton("Ekspor .md", R.drawable.ic_upload) {
                    launchInspectReportExport(entry, InspectionExportFormat.MARKDOWN)
                })
            }
        })

        if (insp == null) {
            tabContentContainer.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Data inspeksi belum tersedia untuk ${entry.displayName}."
                    textSize = 13f
                    setTextColor(palette.textSecondary)
                    setPadding(0, 0, 0, dp(10))
                })
                addView(primaryActionButton("Jalankan Inspeksi", R.drawable.ic_refresh) {
                    LibraryAppScanner.clearCacheFor(entry.packageName)
                    openApkInspectorFor(entry)
                })
            })
            return
        }

        val m = insp.manifest
        val s = insp.signing
        val allNative = insp.splits.flatMap { it.nativeLibInfos }

        // 1. Ringkasan Aplikasi & Engine
        tabContentContainer.addView(sectionHeader("INSPEKSI APK • ${entry.displayName.uppercase()}"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Package", m.packageName))
            addView(infoRow("Versi", "${m.versionName.ifBlank { "n/a" }} (code ${m.versionCode})"))
            addView(infoRow("SDK", "min ${m.minSdk ?: "?"} • target ${m.targetSdk ?: "?"}"))
            addView(infoRow("Engine / Stack", insp.detectedEngines.joinToString(", ").ifEmpty { "Android JVM" }))
            addView(infoRow("ABI", insp.allAbis.sorted().joinToString(", ").ifEmpty { "noarch" }))
            addView(infoRow("Total Ukuran", "${ApkInspectionReportExporter.formatBytes(insp.totalSizeBytes)} (${insp.splits.size} APK)"))
            addView(infoRow("Application", m.applicationClassName?.substringAfterLast('.') ?: "(default)"))
            addView(infoRow("AppComponentFactory", m.appComponentFactory?.substringAfterLast('.') ?: "(none)"))
            addView(infoRow("Debuggable / extractLibs", "${m.debuggable} / ${m.extractNativeLibs?.toString() ?: "default"}"))
        })

        // 2. Analisis Potensi Mod (Statis • Read-Only)
        insp.moddingPotential?.let { mp ->
            tabContentContainer.addView(sectionHeader("ANALISIS POTENSI MOD (${mp.candidates.size} KANDIDAT)"))
            tabContentContainer.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Analisis statis (read-only) — bukan jaminan fitur pasti bisa dimod tanpa uji runtime."
                    textSize = 11f
                    setTextColor(palette.textMuted)
                    setPadding(0, 0, 0, dp(8))
                })
                if (mp.candidates.isEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Belum ada kandidat gameplay lokal terdeteksi secara statis."
                        textSize = 12f
                        setTextColor(palette.textSecondary)
                    })
                } else {
                    for (c in mp.candidates) {
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            setPadding(dp(11), dp(9), dp(11), dp(9))
                            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 11)
                            layoutParams = marginBottom(8)

                            addView(TextView(this@MainActivity).apply {
                                text = c.category.label
                                textSize = 12.5f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(palette.textPrimary)
                            })

                            // Compact badges: Confidence | Locality | Risk
                            addView(LinearLayout(this@MainActivity).apply {
                                orientation = LinearLayout.HORIZONTAL
                                setPadding(0, dp(5), 0, dp(5))
                                val (confFg, confBg) = when (c.confidence) {
                                    ConfidenceLevel.HIGH -> palette.emeraldFg to palette.emeraldBg
                                    ConfidenceLevel.MEDIUM -> palette.infoFg to palette.infoBg
                                    ConfidenceLevel.LOW -> palette.amberFg to palette.amberBg
                                }
                                addView(statusPill("Keyakinan: ${c.confidence.label}", confFg, confBg).apply {
                                    layoutParams = LinearLayout.LayoutParams(
                                        LinearLayout.LayoutParams.WRAP_CONTENT,
                                        LinearLayout.LayoutParams.WRAP_CONTENT
                                    ).apply { marginEnd = dp(5) }
                                })
                                val (locFg, locBg) = when (c.localityStatus) {
                                    LocalityStatus.LIKELY_LOCAL -> palette.emeraldFg to palette.emeraldBg
                                    LocalityStatus.SERVER_DEPENDENT -> palette.roseFg to palette.roseBg
                                    LocalityStatus.UNKNOWN -> palette.neutralPillFg to palette.neutralPillBg
                                }
                                addView(statusPill(c.localityStatus.label, locFg, locBg))
                            })

                            addView(TextView(this@MainActivity).apply {
                                text = "Kesulitan: ${c.difficulty.label} • Risiko Crash: ${c.crashRisk.label}\n${c.supportedPathFeasibility}"
                                textSize = 11f
                                setTextColor(palette.textSecondary)
                            })

                            if (c.evidence.isNotEmpty()) {
                                addView(TextView(this@MainActivity).apply {
                                    text = c.evidence.take(3).joinToString("\n") { "• $it" } +
                                        if (c.evidence.size > 3) "\n• +${c.evidence.size - 3} bukti lainnya di ekspor .md/.txt" else ""
                                    textSize = 10.5f
                                    typeface = Typeface.MONOSPACE
                                    setTextColor(if (c.crashRisk == RiskLevel.HIGH) palette.amberFg else palette.infoFg)
                                    setPadding(0, dp(5), 0, 0)
                                })
                            }
                        })
                    }
                }
            })

            if (mp.excludedSystems.isNotEmpty()) {
                tabContentContainer.addView(sectionHeader("SISTEM TERPISAH (DI LUAR KANDIDAT LOKAL)"))
                tabContentContainer.addView(makeCard().apply {
                    for (ex in mp.excludedSystems) {
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            setPadding(dp(10), dp(8), dp(10), dp(8))
                            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
                            layoutParams = marginBottom(6)
                            addView(TextView(this@MainActivity).apply {
                                text = ex.category.label
                                textSize = 12f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(palette.amberFg)
                            })
                            addView(TextView(this@MainActivity).apply {
                                text = ex.separationNote
                                textSize = 10.5f
                                setTextColor(palette.textSecondary)
                                setPadding(0, dp(2), 0, dp(3))
                            })
                            addView(TextView(this@MainActivity).apply {
                                text = ex.evidence.take(4).joinToString("\n") { "• $it" }
                                textSize = 10f
                                typeface = Typeface.MONOSPACE
                                setTextColor(palette.textMuted)
                            })
                        })
                    }
                })
            }
        }

        // 3. Permukaan Mod (Generic DEX & Asset Surface Discovery)
        insp.moddingSurface?.let { ms ->
            tabContentContainer.addView(sectionHeader("PERMUKAAN MOD (DEX & ASET)"))
            tabContentContainer.addView(makeCard().apply {
                addView(infoRow("Keterbacaan DEX", ms.readabilityStatus))
                addView(infoRow("Class Aplikasi", "${ms.appOwnedClassCount} (${ms.readableClassCount} readable)"))
                if (ms.assetExtensionCounts.isNotEmpty()) {
                    val topExt = ms.assetExtensionCounts.entries.take(5).joinToString(", ") { "${it.key}(${it.value})" }
                    addView(infoRow("Ekstensi Aset", topExt))
                }
                if (ms.subpackageCounts.isNotEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Subpackage: " + ms.subpackageCounts.take(8).joinToString(", ") { "${it.packagePrefix} (${it.classCount})" }
                        textSize = 11f
                        setTextColor(palette.textSecondary)
                        setPadding(0, dp(6), 0, dp(6))
                    })
                }
                if (ms.notableClasses.isNotEmpty()) {
                    for (cls in ms.notableClasses.take(12)) {
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            setPadding(dp(10), dp(8), dp(10), dp(8))
                            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
                            layoutParams = marginBottom(6)
                            addView(TextView(this@MainActivity).apply {
                                text = cls.className.substringAfterLast('.') + "  (${cls.subpackage})"
                                textSize = 12f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(palette.textPrimary)
                            })
                            if (cls.fieldNames.isNotEmpty()) {
                                addView(TextView(this@MainActivity).apply {
                                    text = "Fields: " + cls.fieldNames.take(8).joinToString(", ")
                                    textSize = 10.5f
                                    setTextColor(palette.infoFg)
                                })
                            }
                            if (cls.methodNames.isNotEmpty()) {
                                addView(TextView(this@MainActivity).apply {
                                    text = "Methods: " + cls.methodNames.take(8).joinToString(", ")
                                    textSize = 10.5f
                                    setTextColor(palette.textSecondary)
                                })
                            }
                        })
                    }
                    if (ms.notableClasses.size > 12) {
                        addView(TextView(this@MainActivity).apply {
                            text = "+${ms.notableClasses.size - 12} class utama lainnya tersedia lengkap di ekspor .md / .txt"
                            textSize = 11f
                            setTextColor(palette.textMuted)
                            setPadding(0, dp(2), 0, 0)
                        })
                    }
                }
            })
        }

        // 3. Evaluasi AsaGuard
        val (stFg, stBg) = colorsForTargetStatus(eval.status)
        tabContentContainer.addView(sectionHeader("EVALUASI ASAGUARD"))
        tabContentContainer.addView(makeCard().apply {
            addView(statusPill(eval.status.labelId, stFg, stBg).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(8) }
            })
            addView(infoRow("Kebijakan", eval.policy.decision.name))
            addView(infoRow("Otorisasi", formatAuthorizationLabel(eval)))
            addView(infoRow("Teknis", eval.technical.status.name))
            if (eval.protectionIndications.isNotEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Indikasi statis (non-blokir): " + eval.protectionIndications.joinToString(", ") { it.code }
                    textSize = 11f
                    setTextColor(palette.infoFg)
                    setPadding(0, dp(6), 0, 0)
                })
            }
            if (eval.verifiedBarriers.isNotEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Penghalang: " + eval.verifiedBarriers.joinToString(", ") { it.code }
                    textSize = 11f
                    setTextColor(palette.roseFg)
                    setPadding(0, dp(4), 0, 0)
                })
            }
        })

        // 3. Split APK & Sertifikat Tanda Tangan Digital
        tabContentContainer.addView(sectionHeader("SPLIT APK (${insp.splits.size}) & SERTIFIKAT TANDA TANGAN"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Signature Valid", "${s.verified} (v1=${s.v1Scheme}, v2=${s.v2Scheme}, v3=${s.v3Scheme})"))
            addView(infoRow("Signer SHA-256", s.signerCertSha256?.take(23)?.plus("...") ?: "n/a"))
            if (!s.publicKeyAlgorithm.isNullOrBlank() || !s.signatureAlgorithm.isNullOrBlank()) {
                addView(infoRow("Algoritma", "${s.publicKeyAlgorithm ?: "?"} / ${s.signatureAlgorithm ?: "?"}"))
            }
            if (!s.certSerialHex.isNullOrBlank()) {
                addView(infoRow("Serial (Hex)", s.certSerialHex!!.take(24)))
            }
            if (!s.certNotBeforeUtc.isNullOrBlank() || !s.certNotAfterUtc.isNullOrBlank()) {
                addView(infoRow("Masa Berlaku", "${s.certNotBeforeUtc?.take(10) ?: "?"} s/d ${s.certNotAfterUtc?.take(10) ?: "?"}"))
            }
            s.signerSubjectDn?.let { dn ->
                addView(TextView(this@MainActivity).apply {
                    text = "Subject: $dn"
                    textSize = 10.5f
                    setTextColor(palette.textMuted)
                    setPadding(0, dp(2), 0, dp(2))
                })
            }
            s.signerIssuerDn?.let { dn ->
                addView(TextView(this@MainActivity).apply {
                    text = "Issuer: $dn"
                    textSize = 10.5f
                    setTextColor(palette.textMuted)
                    setPadding(0, 0, 0, dp(8))
                })
            }
            for (sp in insp.splits) {
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    setPadding(dp(11), dp(8), dp(11), dp(8))
                    background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
                    layoutParams = marginBottom(6)
                    addView(TextView(this@MainActivity).apply {
                        val tag = if (sp.isBase) "Base" else (sp.splitName ?: "Split")
                        text = "${sp.fileName}  ($tag)"
                        textSize = 12.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(palette.textPrimary)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "${ApkInspectionReportExporter.formatBytes(sp.sizeBytes)} • ${sp.dexEntries.size} DEX • ${sp.nativeLibs.size} .so • ${sp.sha256.take(16)}..."
                        textSize = 11f
                        setTextColor(palette.textSecondary)
                    })
                })
            }
        })

        // 3b. Patch Manifest, Verifikasi Tanda Tangan & Pemeriksaan Integritas Hash
        insp.patchManifest?.let { pm ->
            val hv = insp.payloadHashVerification
            tabContentContainer.addView(sectionHeader("PATCH MANIFEST & INTEGRITAS HASH"))
            tabContentContainer.addView(makeCard().apply {
                if (hv != null) {
                    val (hLabel, hFg, hBg) = if (hv.allMatched) {
                        Triple("INTEGRITY_OK (${hv.matchedCount}/${hv.totalChecked} Hash Cocok)", palette.emeraldFg, palette.emeraldBg)
                    } else {
                        Triple("INTEGRITY_MISMATCH (${hv.matchedCount}/${hv.totalChecked})", palette.roseFg, palette.roseBg)
                    }
                    addView(statusPill(hLabel, hFg, hBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { bottomMargin = dp(8) }
                    })
                }
                addView(infoRow("Patch Manifest", "Schema v${pm.schemaVersion} • ${pm.patchedAtUtc}"))
                addView(infoRow("Validasi Packager", "16KB=${pm.elf16KbVerified} • DEX4B=${pm.dexAligned4B} • Collision=${pm.hostCollisionChecked}"))
                addView(infoRow("Konfig Diagnostik", if (pm.hasDiagnosticsConfig) "Aktif (diagnostics-config.json)" else "Tidak ada"))
                addView(infoRow("Tanda Tangan Baseline", "${pm.baselineSignatureVerified} (${pm.baselineSignerSha256?.take(17) ?: "n/a"}...)"))
                for (ms in pm.moduleSignatures) {
                    addView(TextView(this@MainActivity).apply {
                        text = "• Modul ${ms.moduleId} v${ms.version} (vc${ms.versionCode}) — ${ms.publisherTrustLevel}"
                        textSize = 11f
                        setTextColor(palette.textSecondary)
                        setPadding(0, dp(3), 0, 0)
                    })
                }
                if (pm.addedEntries.isNotEmpty()) {
                    addView(infoRow("Files Added (.afmod)", "${pm.addedEntries.size} file"))
                    for (add in pm.addedEntries.take(8)) {
                        addView(TextView(this@MainActivity).apply {
                            text = "  + [${add.targetApk}] → ${add.destinationPath}"
                            textSize = 10.5f
                            setTextColor(palette.emeraldFg)
                            setPadding(0, dp(1), 0, 0)
                        })
                    }
                }
                if (pm.replacedEntries.isNotEmpty()) {
                    addView(infoRow("Files Replaced (.afmod)", "${pm.replacedEntries.size} file"))
                    for (rep in pm.replacedEntries.take(8)) {
                        addView(TextView(this@MainActivity).apply {
                            text = "  ↻ [${rep.targetApk}] → ${rep.destinationPath}"
                            textSize = 10.5f
                            setTextColor(palette.infoFg)
                            setPadding(0, dp(1), 0, 0)
                        })
                    }
                }
                if (pm.removedEntries.isNotEmpty()) {
                    addView(infoRow("Files Removed (.afmod)", "${pm.removedEntries.size} file"))
                    for (rem in pm.removedEntries.take(8)) {
                        addView(TextView(this@MainActivity).apply {
                            text = "  − $rem"
                            textSize = 10.5f
                            setTextColor(palette.amberFg)
                            setPadding(0, dp(1), 0, 0)
                        })
                    }
                    if (pm.removedEntries.size > 8) {
                        addView(TextView(this@MainActivity).apply {
                            text = "  ... dan ${pm.removedEntries.size - 8} lainnya (lihat ekspor .md/.txt)"
                            textSize = 10.5f
                            setTextColor(palette.textMuted)
                        })
                    }
                }
            })
        }

        // 4. Native Libraries & 16 KB Alignment
        tabContentContainer.addView(sectionHeader("NATIVE LIBRARIES (${allNative.size})"))
        tabContentContainer.addView(makeCard().apply {
            if (allNative.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Tidak ada native library (.so)."
                    textSize = 12f
                    setTextColor(palette.textMuted)
                })
            } else {
                for (lib in allNative.take(25)) {
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(0, dp(5), 0, dp(5))
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            addView(TextView(this@MainActivity).apply {
                                text = lib.path.substringAfterLast('/')
                                textSize = 12.5f
                                setTypeface(null, Typeface.BOLD)
                                setTextColor(palette.textPrimary)
                            })
                            addView(TextView(this@MainActivity).apply {
                                val comp = if (lib.compressed) "Compressed" else "Stored"
                                text = "${lib.abi} • ${ApkInspectionReportExporter.formatBytes(lib.sizeBytes)} • $comp"
                                textSize = 10.5f
                                setTextColor(palette.textMuted)
                            })
                            if (lib.signatureCheckHints.isNotEmpty()) {
                                addView(TextView(this@MainActivity).apply {
                                    text = "Indikasi sign-check: ${lib.signatureCheckHints.joinToString("; ")}"
                                    textSize = 10f
                                    setTextColor(palette.amberFg)
                                    setPadding(0, dp(2), dp(6), 0)
                                })
                            }
                        })
                        if (lib.signatureCheckHints.isNotEmpty()) {
                            addView(statusPill("Sign-Check", palette.amberFg, palette.amberBg).apply {
                                layoutParams = LinearLayout.LayoutParams(
                                    LinearLayout.LayoutParams.WRAP_CONTENT,
                                    LinearLayout.LayoutParams.WRAP_CONTENT
                                ).apply { marginEnd = dp(5) }
                            })
                        }
                        val (aText, aFg, aBg) = when (lib.elfLoad16KbAligned) {
                            true -> Triple("16 KB OK", palette.emeraldFg, palette.emeraldBg)
                            false -> Triple("Belum 16 KB", palette.amberFg, palette.amberBg)
                            null -> Triple(if (lib.elf64) "n/a" else "32-bit", palette.neutralPillFg, palette.neutralPillBg)
                        }
                        addView(statusPill(aText, aFg, aBg))
                    })
                }
                if (allNative.size > 25) {
                    addView(TextView(this@MainActivity).apply {
                        text = "+${allNative.size - 25} library lainnya (lengkap di file ekspor .md/.txt)"
                        textSize = 11f
                        setTextColor(palette.textMuted)
                        setPadding(0, dp(6), 0, 0)
                    })
                }
            }
        })

        // 5. Ringkasan DEX & Paket Utama
        tabContentContainer.addView(sectionHeader("DEX (${insp.dexSummaries.size}) & PAKET UTAMA"))
        tabContentContainer.addView(makeCard().apply {
            if (insp.dexSummaries.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Tidak ada DEX terdeteksi."
                    textSize = 12f
                    setTextColor(palette.textMuted)
                })
            } else {
                val totalClasses = insp.dexSummaries.sumOf { it.classDefCount }
                val totalMethods = insp.dexSummaries.sumOf { it.methodIdCount }
                addView(infoRow("Total Classes", "$totalClasses"))
                addView(infoRow("Total Methods", "$totalMethods"))
                for (d in insp.dexSummaries.take(8)) {
                    addView(infoRow("${d.entryName} (${d.dexVersion})", "${d.classDefCount} cls • ${ApkInspectionReportExporter.formatBytes(d.sizeBytes)}"))
                }
                if (insp.topDexPackages.isNotEmpty()) {
                    addView(View(this@MainActivity).apply {
                        setBackgroundColor(palette.strokeSubtle)
                        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)).apply {
                            topMargin = dp(6)
                            bottomMargin = dp(6)
                        }
                    })
                    for (pkgItem in insp.topDexPackages.take(12)) {
                        addView(infoRow(pkgItem.packagePrefix, "${pkgItem.classCount} cls"))
                    }
                }
            }
        })

        // 6. Manifest Izin & Komponen
        tabContentContainer.addView(sectionHeader("MANIFEST • IZIN (${m.permissions.size}) & KOMPONEN"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Komponen", "${m.activities.size} Act • ${m.services.size} Svc • ${m.receivers.size} Rcv • ${m.providers.size} Prv"))
            addView(infoRow("Total Aset", "${insp.splits.sumOf { it.assetEntryCount }} file"))
            if (m.permissions.isNotEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = m.permissions.take(15).joinToString("\n") { "• $it" } +
                        if (m.permissions.size > 15) "\n... dan ${m.permissions.size - 15} izin lainnya" else ""
                    textSize = 10.5f
                    typeface = Typeface.MONOSPACE
                    setTextColor(palette.textSecondary)
                    setPadding(0, dp(8), 0, 0)
                })
            }
        })
    }

    private fun buildMatchedModuleRow(m: MatchedModuleEntry): LinearLayout {
        val rec = m.record
        val (fg, bg) = colorsForMatchState(m.state)
        return LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 12)
            layoutParams = marginBottom(8)

            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    addView(TextView(this@MainActivity).apply {
                        text = "${rec.name}  v${rec.version}"
                        textSize = 13.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(palette.textPrimary)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "${rec.author} • ${m.supportedAbis.joinToString("/")}"
                        textSize = 11f
                        setTextColor(palette.textMuted)
                    })
                    if (m.addEntries.isNotEmpty()) {
                        val preview = m.addEntries.take(2).joinToString(", ") { "[${it.targetApk}] ${it.destinationPath}" }
                        val extra = if (m.addEntries.size > 2) " +${m.addEntries.size - 2}" else ""
                        addView(TextView(this@MainActivity).apply {
                            text = "Files added (${m.addEntries.size}): $preview$extra"
                            textSize = 10.5f
                            setTextColor(palette.emeraldFg)
                            setPadding(0, dp(2), 0, 0)
                        })
                    }
                    if (m.replaceEntries.isNotEmpty()) {
                        val preview = m.replaceEntries.take(2).joinToString(", ") { "[${it.targetApk}] ${it.destinationPath}" }
                        val extra = if (m.replaceEntries.size > 2) " +${m.replaceEntries.size - 2}" else ""
                        addView(TextView(this@MainActivity).apply {
                            text = "Files replaced (${m.replaceEntries.size}): $preview$extra"
                            textSize = 10.5f
                            setTextColor(palette.infoFg)
                            setPadding(0, dp(2), 0, 0)
                        })
                    }
                    if (m.removeEntries.isNotEmpty()) {
                        val preview = m.removeEntries.take(2).joinToString(", ")
                        val extra = if (m.removeEntries.size > 2) " +${m.removeEntries.size - 2}" else ""
                        addView(TextView(this@MainActivity).apply {
                            text = "Files removed (${m.removeEntries.size}): $preview$extra"
                            textSize = 10.5f
                            setTextColor(palette.amberFg)
                            setPadding(0, dp(2), 0, 0)
                        })
                    }
                })

                val canToggle = m.state == ModuleMatchState.ACTIVE ||
                    m.state == ModuleMatchState.COMPATIBLE ||
                    m.state == ModuleMatchState.UPDATE_AVAILABLE
                if (canToggle) {
                    addView(themedSwitch(rec.enabled) { checked ->
                        registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, checked)
                        showBanner(
                            "${rec.name} ${if (checked) "aktif" else "nonaktif"}. Ketuk Patch & Sign untuk menerapkan.",
                            if (checked) palette.violetPrimary else palette.textSecondary,
                            R.drawable.ic_spark_forge
                        )
                        refreshLibrary(deepPkg = rec.targetPackage)
                    })
                }
            })

            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, dp(6), 0, 0)
                addView(statusPill(m.state.label, fg, bg).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(6) }
                })
                if (m.state == ModuleMatchState.INCOMPATIBLE || m.state == ModuleMatchState.BLOCKED) {
                    addView(TextView(this@MainActivity).apply {
                        text = m.reason
                        textSize = 10.5f
                        setTextColor(palette.textSecondary)
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    })
                }
            })
        }
    }

    // ==================== TAB 2: MODULES ====================
    private fun renderModulesTab() {
        val allRecords = registryStore.listRecords()

        // Clean Header + Import button
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(10)

            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                addView(TextView(this@MainActivity).apply {
                    text = "MODUL (.AFMOD)"
                    textSize = 11f
                    letterSpacing = 0.08f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.textMuted)
                })
                addView(TextView(this@MainActivity).apply {
                    text = "${allRecords.size} modul tersimpan"
                    textSize = 12f
                    setTextColor(palette.textSecondary)
                })
            })

            addView(primaryPillButton("Impor", R.drawable.ic_plus_circle) {
                launchAfmodPicker()
            })
        })

        if (allRecords.isEmpty()) {
            tabContentContainer.addView(makeCard().apply {
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(20), dp(28), dp(20), dp(28))
                addView(tintedIcon(R.drawable.ic_nav_modules, palette.textMuted, 28).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(28), dp(28)).apply { bottomMargin = dp(10) }
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada modul"
                    textSize = 14f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(palette.textPrimary)
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Ketuk Impor untuk menambahkan file .afmod."
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setTextColor(palette.textMuted)
                    setPadding(0, dp(5), 0, 0)
                })
            })
            return
        }

        // Live Search Bar
        val clearBtn = TextView(this).apply {
            text = "✕"
            textSize = 13f
            setTextColor(palette.textMuted)
            gravity = Gravity.CENTER
            setPadding(dp(10), dp(6), dp(10), dp(6))
            visibility = if (moduleSearchQuery.isNotEmpty()) View.VISIBLE else View.GONE
        }
        val searchBox = EditText(this).apply {
            hint = "Cari modul..."
            setHintTextColor(palette.textMuted)
            setTextColor(palette.textPrimary)
            setText(moduleSearchQuery)
            textSize = 13.5f
            isSingleLine = true
            imeOptions = EditorInfo.IME_ACTION_SEARCH
            background = null
            setPadding(dp(14), dp(10), dp(6), dp(10))
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    val q = s?.toString()?.trim() ?: ""
                    if (q != moduleSearchQuery) {
                        moduleSearchQuery = q
                        clearBtn.visibility = if (q.isNotEmpty()) View.VISIBLE else View.GONE
                        populateModulesList(allRecords)
                        syncSystemBackCallback()
                    }
                }
            })
        }
        clearBtn.setOnClickListener { searchBox.setText("") }
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            background = roundedBox(palette.surfaceCard, palette.strokeSubtle, 13)
            layoutParams = marginBottom(9)
            addView(searchBox)
            addView(clearBtn)
        })

        // Text-Only Target Filter Chips
        val filterScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = marginBottom(10)
        }
        val filterRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        val filterOptions = mutableListOf("ALL" to "Semua", "ENABLED" to "Aktif")
        for (pkg in allRecords.map { it.targetPackage }.distinct().sorted()) {
            filterOptions += pkg to displayNameForPkg(pkg)
        }
        for ((key, lbl) in filterOptions) {
            filterRow.addView(filterChip(lbl, selected = (moduleFilterKey == key)) {
                moduleFilterKey = key
                renderActiveTab()
            })
        }
        filterScroll.addView(filterRow)
        tabContentContainer.addView(filterScroll)

        val listHost = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        moduleListContainer = listHost
        tabContentContainer.addView(listHost)
        populateModulesList(allRecords)
    }

    private fun populateModulesList(allRecords: List<RegisteredModuleRecord>) {
        val host = moduleListContainer ?: return
        host.removeAllViews()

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
                rec.targetPackage.lowercase().contains(qLower) ||
                displayNameForPkg(rec.targetPackage).lowercase().contains(qLower)
            matchesFilter && matchesSearch
        }

        val matchByKey = mutableMapOf<String, MatchedModuleEntry>()
        for (entry in libraryEntries) {
            for (m in entry.matchSummary.matches) {
                matchByKey["${m.record.moduleId}@${m.record.versionCode}"] = m
            }
        }

        if (filteredRecords.isEmpty()) {
            host.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Tidak ada modul yang cocok."
                    textSize = 12.5f
                    setTextColor(palette.textMuted)
                })
            })
            return
        }

        for (rec in filteredRecords) {
            val matched = matchByKey["${rec.moduleId}@${rec.versionCode}"]
            val matchState = matched?.state ?: ModuleMatchState.BLOCKED
            val (stateFg, stateBg) = if (matched != null) {
                colorsForMatchState(matchState)
            } else {
                palette.neutralPillFg to palette.neutralPillBg
            }
            val stateText = matched?.state?.label ?: "Target Belum Ada"
            val trustText = when (rec.trustLevel) {
                PublisherTrustLevel.TRUSTED_BUILTIN -> "Resmi"
                PublisherTrustLevel.TRUSTED_USER_PINNED -> "Disetujui"
                else -> "Tak Dikenal"
            }

            host.addView(makeCard().apply {
                setPadding(dp(14), dp(13), dp(14), dp(13))
                layoutParams = marginBottom(10)

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL

                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = rec.name
                            textSize = 14.5f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(palette.textPrimary)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = "v${rec.version} • ${rec.author}"
                            textSize = 11.5f
                            setTextColor(palette.textSecondary)
                            setPadding(0, dp(2), 0, 0)
                        })
                    })

                    addView(themedSwitch(rec.enabled) { checked ->
                        registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, checked)
                        showBanner(
                            "${rec.name} ${if (checked) "diaktifkan" else "dinonaktifkan"}.",
                            if (checked) palette.violetPrimary else palette.textSecondary,
                            R.drawable.ic_spark_forge
                        )
                        refreshLibrary(deepPkg = rec.targetPackage)
                    })
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, dp(9), 0, dp(9))
                    addView(statusPill(stateText, stateFg, stateBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(displayNameForPkg(rec.targetPackage), palette.neutralPillFg, palette.neutralPillBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(trustText, palette.infoFg, palette.infoBg))
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    addView(iconChip("Detail", R.drawable.ic_info, palette.textSecondary) { showModuleDetailsDialog(rec) })
                    addView(iconChip("Ekspor", R.drawable.ic_upload, palette.textSecondary) { launchAfmodExport(rec) })
                    addView(iconChip("Hapus", R.drawable.ic_trash, palette.roseFg) {
                        registryStore.deleteModuleVersion(rec.moduleId, rec.versionCode)
                        logLine("Deleted ${rec.moduleId} v${rec.version}")
                        showBanner("${rec.name} v${rec.version} dihapus.", palette.textSecondary, R.drawable.ic_trash)
                        refreshLibrary(deepPkg = selectedLibraryPkg)
                    })
                })
            })
        }
    }

    // ==================== TAB 3: HISTORY & RECOVERY ====================
    private fun renderHistoryTab() {
        val candidatePkgs = linkedSetOf<String>()
        selectedLibraryPkg?.let { candidatePkgs += it }
        historyFocusPkg?.let { candidatePkgs += it }
        baselineVaultRoot.listFiles { f -> f.isDirectory }?.forEach { candidatePkgs += it.name }
        File(filesDir, "rollback").listFiles { f -> f.isDirectory }?.forEach { candidatePkgs += it.name }
        libraryEntries.filter { it.isPatchedByAsaForge || it.hasCleanBaseline }.forEach { candidatePkgs += it.packageName }

        val activePkg = historyFocusPkg?.takeIf { it in candidatePkgs } ?: candidatePkgs.firstOrNull()
        if (candidatePkgs.size > 1) {
            val hScroll = HorizontalScrollView(this).apply {
                isHorizontalScrollBarEnabled = false
                layoutParams = marginBottom(10)
            }
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            for (pkg in candidatePkgs) {
                row.addView(filterChip(displayNameForPkg(pkg), selected = (pkg == activePkg)) {
                    historyFocusPkg = pkg
                    renderActiveTab()
                })
            }
            hScroll.addView(row)
            tabContentContainer.addView(hScroll)
        }

        if (activePkg != null) {
            val focusName = displayNameForPkg(activePkg)
            val snapshots = rollbackManager.listSnapshots(activePkg)
            val hasBaseline = CleanBaselineVault.hasBaseline(activePkg, baselineVaultRoot)
            if (snapshots.isNotEmpty() || hasBaseline) {
                tabContentContainer.addView(sectionHeader("CADANGAN VERSI • ${focusName.uppercase()}"))
                tabContentContainer.addView(makeCard().apply {
                    addView(TextView(this@MainActivity).apply {
                        text = "Pulihkan versi mod sebelumnya tanpa menghapus data aplikasi."
                        textSize = 11.5f
                        setTextColor(palette.textSecondary)
                        setPadding(0, 0, 0, dp(10))
                    })

                    for (snap in snapshots) {
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.HORIZONTAL
                            gravity = Gravity.CENTER_VERTICAL
                            setPadding(dp(12), dp(10), dp(12), dp(10))
                            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 12)
                            layoutParams = marginBottom(8)

                            addView(LinearLayout(this@MainActivity).apply {
                                orientation = LinearLayout.VERTICAL
                                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                                addView(TextView(this@MainActivity).apply {
                                    text = snap.label
                                    textSize = 13f
                                    setTypeface(null, Typeface.BOLD)
                                    setTextColor(palette.textPrimary)
                                })
                                addView(TextView(this@MainActivity).apply {
                                    text = "${snap.timestampUtc} • ${snap.splitCount} APK"
                                    textSize = 11f
                                    setTextColor(palette.textMuted)
                                })
                            })

                            addView(iconChip("Pulihkan", R.drawable.ic_rotate_ccw, palette.amberFg) {
                                restoreRollbackSnapshot(snap)
                            }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
                        })
                    }

                    if (hasBaseline) {
                        addView(secondaryActionButton(
                            label = "Kembalikan ke Versi Asli",
                            iconRes = R.drawable.ic_shield_lock,
                            accentColor = palette.roseFg
                        ) {
                            confirmCleanBaselineRestore(activePkg)
                        })
                    }
                })
            }
        }

        val entries = historyStore.listEntries()
        tabContentContainer.addView(sectionHeader("AKTIVITAS TERBARU"))
        if (entries.isEmpty()) {
            tabContentContainer.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada catatan aktivitas."
                    textSize = 12.5f
                    setTextColor(palette.textMuted)
                })
            })
        } else {
            val timelineCard = makeCard()
            val recent = entries.take(20)
            for ((idx, e) in recent.withIndex()) {
                timelineCard.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(0, dp(8), 0, dp(8))
                    addView(tintedIcon(
                        when {
                            e.action.contains("INSTALL") -> R.drawable.ic_check_circle
                            e.action.contains("PATCH") -> R.drawable.ic_spark_forge
                            e.action.contains("ROLLBACK") -> R.drawable.ic_rotate_ccw
                            else -> R.drawable.ic_plus_circle
                        },
                        palette.violetPrimary,
                        16
                    ).apply { layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply { marginEnd = dp(10) } })

                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = "${readableHistoryAction(e.action)} • ${displayNameForPkg(e.targetPackage)}"
                            textSize = 13f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(palette.textPrimary)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = "${e.summary}\n${e.timestampUtc}"
                            textSize = 11f
                            setTextColor(palette.textMuted)
                        })
                    })
                })
                if (idx < recent.lastIndex) {
                    timelineCard.addView(View(this).apply {
                        setBackgroundColor(palette.strokeSubtle)
                        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
                    })
                }
            }
            tabContentContainer.addView(timelineCard)
        }
    }

    private fun readableHistoryAction(action: String): String = when {
        action.contains("PATCH") -> "Patch & Sign"
        action.contains("INSTALL") -> "Pemasangan"
        action.contains("ROLLBACK") -> "Pemulihan"
        action.contains("IMPORT_AFMOD") -> "Impor Modul"
        action.contains("IMPORT_APK") -> "Impor APK"
        action.contains("TARGET") -> "Target Terdaftar"
        else -> action
    }

    // ==================== TAB 4: SETTINGS ====================
    private fun formatAuthorizationLabel(eval: TargetEvaluationReport): String {
        if (eval.authorization.status != AuthorizationStatus.AUTHORIZED) return "-"
        return when (eval.authorization.basis) {
            AuthorizationBasis.SELF_OWNED_SANDBOX -> "Milik Sendiri"
            AuthorizationBasis.OPEN_SOURCE_PERMISSIVE -> "Open-Source"
            AuthorizationBasis.EXPLICIT_OWNER_AUTHORIZATION -> "Izin Pemilik"
            else -> "-"
        }
    }

    private fun renderSettingsTab() {
        // 1. Dynamic Target Registry (compact summary + searchable manage dialog)
        val externalDescs = targetRegistryStore.listAllDescriptors().filter { !it.builtIn }
        tabContentContainer.addView(sectionHeader("DYNAMIC TARGET REGISTRY"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Target Terdaftar", if (externalDescs.isEmpty()) "0 target" else "${externalDescs.size} target"))
            addView(TextView(this@MainActivity).apply {
                text = "Impor file .aftarget atau .target.json untuk mendukung aplikasi baru."
                textSize = 11.5f
                setTextColor(palette.textSecondary)
                setPadding(0, dp(4), 0, dp(10))
            })
            addView(primaryActionButton(
                label = "Impor Target (.aftarget / .target.json)",
                iconRes = R.drawable.ic_plus_circle
            ) {
                launchTargetDescriptorPicker()
            })
            if (externalDescs.isNotEmpty()) {
                addView(secondaryActionButton(
                    label = "Kelola Target Terdaftar (${externalDescs.size})",
                    iconRes = R.drawable.ic_layers,
                    accentColor = palette.infoFg
                ) {
                    showManageTargetsDialog()
                })
            }
        })

        // 2. Trusted Publishers (compact summary + scrollable manage dialog)
        val builtin = trustStore.getBuiltinFingerprints()
        val pinned = trustStore.getUserPinnedFingerprints()
        tabContentContainer.addView(sectionHeader("PENERBIT TEPERCAYA"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Bawaan", "${builtin.size} kunci"))
            addView(infoRow("Disetujui Pengguna", "${pinned.size} kunci"))
            addView(secondaryActionButton(
                label = if (pinned.isEmpty()) "Lihat Kunci Penerbit (${builtin.size})" else "Kelola Penerbit (${builtin.size + pinned.size})",
                iconRes = R.drawable.ic_shield_lock,
                accentColor = palette.violetPrimary
            ) {
                showManagePublishersDialog()
            })
        })

        // 3. About (clean & grounded)
        tabContentContainer.addView(sectionHeader("TENTANG"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Versi", "Asa Forge v$APP_VERSION ($APP_VERSION_CODE)"))
            addView(infoRow("Perangkat", "Android ${Build.VERSION.RELEASE} • ${Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"}"))
            addView(infoRow("Tema", if (palette.isDark) "Otomatis (Gelap)" else "Otomatis (Terang)"))
        })

        // 4. Developer Mode (hidden sandboxes, console, hashes & diagnostics export)
        val devEnabled = DeveloperModePrefs.isDeveloperModeEnabled(this)
        tabContentContainer.addView(sectionHeader("DEVELOPER MODE"))
        tabContentContainer.addView(makeCard().apply {
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    addView(TextView(this@MainActivity).apply {
                        text = "Developer Mode"
                        textSize = 14.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(palette.textPrimary)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "Tampilkan sandbox, konsol log, dan ekspor diagnostik."
                        textSize = 11.5f
                        setTextColor(palette.textSecondary)
                        setPadding(0, dp(2), dp(8), 0)
                    })
                })

                addView(themedSwitch(devEnabled) { checked ->
                    DeveloperModePrefs.setDeveloperModeEnabled(this@MainActivity, checked)
                    if (!checked) {
                        showRawConsoleLog = false
                        if (selectedLibraryPkg != null && LibraryAppScanner.isBuiltInSandbox(selectedLibraryPkg!!)) {
                            selectedLibraryPkg = null
                        }
                    }
                    showBanner(
                        if (checked) "Developer Mode aktif." else "Developer Mode nonaktif.",
                        if (checked) palette.infoFg else palette.textSecondary,
                        R.drawable.ic_info
                    )
                    refreshLibrary(deepPkg = selectedLibraryPkg)
                })
            })

            if (devEnabled) {
                addView(View(this@MainActivity).apply {
                    setBackgroundColor(palette.strokeSubtle)
                    layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1)).apply {
                        topMargin = dp(10)
                        bottomMargin = dp(8)
                    }
                })
                addView(infoRow("SHA-256 APK", launcherApkSha.take(20) + "..."))
                addView(infoRow("Kunci Lokal", localTargetSignerSha.take(20) + "..."))
                addView(secondaryActionButton(
                    label = "Ekspor Log Diagnostik (.txt)",
                    iconRes = R.drawable.ic_upload,
                    accentColor = palette.violetPrimary
                ) {
                    val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TITLE, "asaforge-diagnostics.txt")
                    }
                    @Suppress("DEPRECATION")
                    startActivityForResult(intent, REQ_EXPORT_DIAG)
                })
                addView(secondaryActionButton(
                    label = if (showRawConsoleLog) "Sembunyikan Developer Console" else "Tampilkan Developer Console",
                    iconRes = R.drawable.ic_nav_diagnostics,
                    accentColor = palette.textSecondary
                ) {
                    showRawConsoleLog = !showRawConsoleLog
                    renderActiveTab()
                })
                if (showRawConsoleLog) {
                    addView(TextView(this@MainActivity).apply {
                        text = diagBuffer.toString()
                        textSize = 10.5f
                        typeface = Typeface.MONOSPACE
                        setTextColor(palette.textSecondary)
                        setPadding(dp(10), dp(10), dp(10), dp(10))
                        background = roundedBox(palette.consoleBg, palette.strokeSubtle, 10)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { topMargin = dp(8) }
                    })
                }
            }
        })
    }

    private fun showManageTargetsDialog() {
        var dialogRef: AlertDialog? = null
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(8))
        }
        val searchBox = EditText(this).apply {
            hint = "Cari target terdaftar..."
            setHintTextColor(palette.textMuted)
            setTextColor(palette.textPrimary)
            textSize = 13f
            isSingleLine = true
            setPadding(dp(12), dp(9), dp(12), dp(9))
            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 11)
            layoutParams = marginBottom(10)
        }
        root.addView(searchBox)

        val listCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (resources.displayMetrics.heightPixels * 0.48f).toInt().coerceAtLeast(dp(220))
            )
            addView(listCol)
        }
        root.addView(scroll)

        fun populate(query: String) {
            listCol.removeAllViews()
            val q = query.trim().lowercase()
            val items = targetRegistryStore.listAllDescriptors()
                .filter { !it.builtIn }
                .filter { q.isEmpty() || it.displayName.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
                .sortedBy { it.displayName.lowercase() }
            if (items.isEmpty()) {
                listCol.addView(TextView(this).apply {
                    text = if (q.isEmpty()) "Belum ada target eksternal terdaftar." else "Tidak ada target cocok."
                    textSize = 12.5f
                    setTextColor(palette.textMuted)
                    setPadding(dp(4), dp(8), dp(4), dp(8))
                })
                return
            }
            for (d in items) {
                listCol.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 11)
                    layoutParams = marginBottom(6)
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = d.displayName
                            textSize = 13f
                            setTypeface(null, Typeface.BOLD)
                            setTextColor(palette.textPrimary)
                        })
                        addView(TextView(this@MainActivity).apply {
                            text = d.packageName
                            textSize = 10.5f
                            setTextColor(palette.textMuted)
                        })
                    })
                    addView(iconChip("Hapus", R.drawable.ic_trash, palette.roseFg) {
                        targetRegistryStore.removeUserDescriptor(d.packageName)
                        LibraryAppScanner.clearCacheFor(d.packageName)
                        showBanner("Target ${d.displayName} dihapus.", palette.textSecondary, R.drawable.ic_info)
                        refreshLibrary(deepPkg = selectedLibraryPkg)
                        populate(searchBox.text?.toString().orEmpty())
                        if (targetRegistryStore.listAllDescriptors().none { !it.builtIn }) {
                            dialogRef?.dismiss()
                        }
                    }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
                })
            }
        }

        populate("")
        searchBox.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
            override fun afterTextChanged(s: Editable?) { populate(s?.toString().orEmpty()) }
        })

        dialogRef = AlertDialog.Builder(this)
            .setTitle("Dynamic Target Registry")
            .setView(root)
            .setPositiveButton("Tutup", null)
            .show()
    }

    private fun showManagePublishersDialog() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(10), dp(16), dp(6))
        }
        val listCol = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                (resources.displayMetrics.heightPixels * 0.45f).toInt().coerceAtLeast(dp(200))
            )
            addView(listCol)
        }
        root.addView(scroll)

        fun populate() {
            listCol.removeAllViews()
            val builtin = trustStore.getBuiltinFingerprints().sorted()
            val pinned = trustStore.getUserPinnedFingerprints().sorted()

            listCol.addView(TextView(this).apply {
                text = "Penerbit Bawaan (${builtin.size})"
                textSize = 11.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(palette.textMuted)
                setPadding(0, dp(2), 0, dp(5))
            })
            for (fp in builtin) {
                listCol.addView(LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
                    layoutParams = marginBottom(6)
                    addView(TextView(this@MainActivity).apply {
                        text = fp.take(26) + "..."
                        textSize = 11f
                        typeface = Typeface.MONOSPACE
                        setTextColor(palette.textPrimary)
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                    })
                    addView(statusPill("Resmi", palette.emeraldFg, palette.emeraldBg))
                })
            }

            listCol.addView(TextView(this).apply {
                text = "Disetujui Pengguna (${pinned.size})"
                textSize = 11.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(palette.textMuted)
                setPadding(0, dp(8), 0, dp(5))
            })
            if (pinned.isEmpty()) {
                listCol.addView(TextView(this).apply {
                    text = "Belum ada kunci penerbit tambahan."
                    textSize = 12f
                    setTextColor(palette.textMuted)
                    setPadding(dp(2), dp(2), dp(2), dp(6))
                })
            } else {
                for (fp in pinned) {
                    listCol.addView(LinearLayout(this).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(10), dp(8), dp(10), dp(8))
                        background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
                        layoutParams = marginBottom(6)
                        addView(TextView(this@MainActivity).apply {
                            text = fp.take(23) + "..."
                            textSize = 11f
                            typeface = Typeface.MONOSPACE
                            setTextColor(palette.textPrimary)
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        })
                        addView(iconChip("Cabut", R.drawable.ic_trash, palette.roseFg) {
                            trustStore.unpinPublisherFingerprint(fp)
                            logLine("Unpinned publisher $fp")
                            showBanner("Kunci penerbit dicabut.", palette.textSecondary, R.drawable.ic_trash)
                            refreshLibrary(deepPkg = selectedLibraryPkg)
                            populate()
                        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
                    })
                }
            }
        }

        populate()
        AlertDialog.Builder(this)
            .setTitle("Penerbit Tepercaya")
            .setView(root)
            .setPositiveButton("Tutup", null)
            .show()
    }

    // ==================== CORE ACTIONS ====================
    private fun runPatchForTarget(pkg: String) {
        val label = displayNameForPkg(pkg)
        loadingOverlay.show(
            title = "Memproses $label",
            subtitle = "Memverifikasi modul dan APK...",
            progressFraction = 0.2f
        )

        executor.execute {
            try {
                logLine("\n=== Clean-Baseline Patch ($pkg) ===")
                val payloads = registryStore.loadVerifiedPayloadsForTarget(pkg)
                require(payloads.isNotEmpty()) { "Belum ada modul aktif untuk $label." }

                runOnUiThread {
                    loadingOverlay.update("Memproses $label", "Menyiapkan baseline...", 0.42f)
                }

                val installed = InstalledPackageHelper.findInstalledSplitSet(this, pkg)
                val installedReport = installed?.let { ApkInspector.inspectSplitSet(it) }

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
                    logLine("Saved pre-update snapshot ($prevLabel).")
                }

                val offlineSplits = offlineLibraryStore.resolveSplitSet(pkg)
                val baselineSource = installed ?: offlineSplits
                val baseline = CleanBaselineVault.resolveOrCapture(pkg, baselineSource, baselineVaultRoot)

                val stagingDir = File(cacheDir, "asaforge_stage_$pkg")
                val staged = SplitApkManager.stageSplitSet(baseline.splitSet, stagingDir)
                val bridgeDex = assets.open("asaforge/asa-bridge-runtime.dex").use { it.readBytes() }
                val outDir = savedOutputDirFor(pkg)

                runOnUiThread {
                    loadingOverlay.update(
                        "Memproses $label",
                        "Menyematkan ${payloads.size} modul & menandatangani APK...",
                        0.72f
                    )
                }

                val meta = targetMetaFor(pkg)
                val nativeBridgeCaps = setOf("LUA_54", "NATIVE_CABI", "NATIVE_BRIDGE")
                val needsNativeBridge = meta.supportsLuaHost || payloads.any { mod ->
                    mod.luaScripts.isNotEmpty() ||
                        mod.requestedCapabilities.any { cap -> cap.uppercase() in nativeBridgeCaps }
                }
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
                    loadingOverlay.update("Hampir Selesai", "Menyimpan cadangan...", 0.94f)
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
                    summary = "${result.signedSplitSet.allApks.size} APK ($buildLabel)",
                    moduleIds = result.orderedModuleIds,
                    outputSha256 = baseSha
                )

                val signerMatches = installedReport != null &&
                    installedReport.signing.signerCertSha256.equals(result.signerCertSha256, ignoreCase = true)
                val hv = result.payloadHashVerification
                val baseSig = result.signingSummariesByApk["base.apk"]
                val sigSchemes = buildList {
                    if (baseSig?.v1Scheme == true) add("v1")
                    if (baseSig?.v2Scheme == true) add("v2")
                    if (baseSig?.v3Scheme == true) add("v3")
                }.joinToString("/").ifEmpty { "v2/v3" }
                val outcome = LauncherPatchOutcome(
                    packageName = pkg,
                    success = result.verifiedByApkVerifier && (hv?.allMatched != false),
                    rolledBack = false,
                    statusLabel = "PATCH_SUCCESS",
                    targetApkNames = result.targetApkNames.ifEmpty { result.signedSplitSet.allApks.map { it.name } },
                    addedEntries = result.addedEntries,
                    replacedEntries = result.replacedEntries,
                    removedEntries = result.removedEntries,
                    signatureVerified = result.verifiedByApkVerifier,
                    signatureSummary = if (result.verifiedByApkVerifier) {
                        "Verified ($sigSchemes) • ${result.signerCertSha256.take(17)}..."
                    } else {
                        "Verification Failed"
                    },
                    integrityVerified = hv?.allMatched == true,
                    integritySummary = if (hv != null) {
                        val st = if (hv.allMatched) "INTEGRITY_OK" else "INTEGRITY_MISMATCH"
                        "$st (${hv.matchedCount}/${hv.totalChecked} SHA-256)"
                    } else {
                        "Verified"
                    },
                    errorDiagnostics = null
                )
                logLine(
                    "PATCH_SAVED_OK splits=${result.signedSplitSet.allApks.size} bridge=${result.bridgeDexName} " +
                        "mods=${result.moduleDexById} add=${result.addedEntries.size} rep=${result.replacedEntries.size} " +
                        "rem=${result.removedEntries.size} verified=${result.verifiedByApkVerifier}"
                )

                runOnUiThread {
                    lastPatchOutcomeByPkg[pkg] = outcome
                    loadingOverlay.dismiss()
                    val msg = if (signerMatches || installed == null) {
                        "$label siap dipasang."
                    } else {
                        "$label siap. Hapus versi asli dulu (Langkah 1), lalu Install."
                    }
                    showBanner(msg, palette.emeraldFg, R.drawable.ic_check_circle)
                    renderActiveTab()
                }
            } catch (e: Exception) {
                logLine("PATCH_ERROR: ${e.javaClass.simpleName}: ${e.message}")
                val failOutcome = LauncherPatchOutcome(
                    packageName = pkg,
                    success = false,
                    rolledBack = true,
                    statusLabel = "PATCH_FAILED",
                    targetApkNames = listOf("base.apk"),
                    addedEntries = emptyList(),
                    replacedEntries = emptyList(),
                    removedEntries = emptyList(),
                    signatureVerified = false,
                    signatureSummary = "Dibatalkan (Rollback)",
                    integrityVerified = false,
                    integritySummary = "Dibatalkan (Rollback)",
                    errorDiagnostics = "${e.javaClass.simpleName}: ${e.message ?: "Gagal memproses modul."}"
                )
                runOnUiThread {
                    lastPatchOutcomeByPkg[pkg] = failOutcome
                    loadingOverlay.dismiss()
                    val msg = e.message ?: "Gagal memproses modul."
                    showBanner(msg, palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                    renderActiveTab()
                }
            }
        }
    }

    private fun runInstallSaved(pkg: String) {
        val label = displayNameForPkg(pkg)
        loadingOverlay.show(
            title = "Memasang $label",
            subtitle = "Menyiapkan pemasangan Android...",
            progressFraction = 0.55f
        )
        executor.execute {
            try {
                val signedDir = File(savedOutputDirFor(pkg), "signed")
                require(File(signedDir, "base.apk").exists()) {
                    "Belum ada hasil patch untuk $label."
                }
                val sessionId = InstallationManager.installSplitSet(this, SplitApkManager.resolveFromDirectory(signedDir))
                logLine("Committed PackageInstaller session #$sessionId for $pkg")
            } catch (e: Exception) {
                logLine("INSTALL_ERROR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    val msg = e.message ?: "Gagal memulai pemasangan."
                    showBanner(msg, palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    private fun restoreRollbackSnapshot(snap: RollbackSnapshotMeta) {
        loadingOverlay.show(
            title = "Memulihkan Versi",
            subtitle = "Menyiapkan ${snap.label}...",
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
                    showBanner("Gagal memulihkan versi: ${e.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    private fun confirmCleanBaselineRestore(pkg: String) {
        val label = displayNameForPkg(pkg)
        val currentlyInstalled = InstalledPackageHelper.findInstalledSplitSet(this, pkg) != null
        val builder = AlertDialog.Builder(this)
            .setTitle("Kembalikan $label ke Versi Asli?")
            .setMessage(
                "Memasang ulang APK asli memerlukan penghapusan versi mod terlebih dahulu, yang akan mereset data aplikasi $label."
            )
            .setNegativeButton("Batal", null)

        if (currentlyInstalled) {
            builder.setNeutralButton("1. Hapus Versi Mod") { _, _ -> launchUninstall(pkg) }
        }
        builder.setPositiveButton(if (currentlyInstalled) "2. Pasang Versi Asli" else "Pasang Versi Asli") { _, _ ->
            loadingOverlay.show("Memulihkan Versi Asli", "Menyiapkan paket asli $label...", 0.6f)
            executor.execute {
                try {
                    val baseDir = File(baselineVaultRoot, pkg)
                    val splitSet = SplitApkManager.resolveFromDirectory(baseDir)
                    val sessionId = InstallationManager.installSplitSet(this, splitSet)
                    historyStore.append("APK_ROLLBACK", pkg, "Memulihkan versi asli $label")
                    logLine("Committed Clean Baseline restore (session #$sessionId)")
                } catch (e: Exception) {
                    logLine("BASELINE_RESTORE_ERROR: ${e.message}")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        showBanner("Gagal memulihkan versi asli: ${e.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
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
            "Nama: ${rec.name}\nVersi: ${rec.version}\nTarget: ${displayNameForPkg(rec.targetPackage)}"
        } else {
            val m = parsed.manifest
            buildString {
                appendLine("Nama: ${m.name}")
                appendLine("Versi: ${m.version} (${m.versionCode})")
                appendLine("Pembuat: ${m.author}")
                appendLine("Target: ${displayNameForPkg(m.targetPackage)} (${m.targetPackage})")
                appendLine("API: v${m.minAsaApiVersion}" + (m.maxAsaApiVersion?.let { "..v$it" } ?: ""))
                appendLine("ABI: ${m.supportedAbis.joinToString()}")
                appendLine("Tanda Tangan: ${parsed.signatureReport.trustLevel}")
                appendLine("Isi: ${m.payloads.size} file terverifikasi")
            }
        }
        AlertDialog.Builder(this)
            .setTitle(rec.name)
            .setMessage(msg)
            .setPositiveButton("Tutup", null)
            .show()
    }

    // ==================== SAF PICKERS & IMPORT HANDLERS ====================
    private fun launchExternalApkImportPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_IMPORT_EXTERNAL_APK)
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

    private fun launchInspectReportExport(entry: LibraryAppEntry, format: InspectionExportFormat) {
        val insp = entry.inspection ?: return
        pendingInspectExport = entry to format
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = format.mimeType
            putExtra(Intent.EXTRA_TITLE, ApkInspectionReportExporter.defaultFileName(insp, format))
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_EXPORT_INSPECT_REPORT)
    }

    private fun launchTargetDescriptorPicker() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQ_IMPORT_TARGET_DESC)
    }

    @Deprecated("Standard Activity result API")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK || data == null) return

        if (requestCode == REQ_IMPORT_EXTERNAL_APK) {
            val uris = mutableListOf<Uri>()
            val clip = data.clipData
            if (clip != null && clip.itemCount > 0) {
                for (i in 0 until clip.itemCount) {
                    clip.getItemAt(i).uri?.let { uris += it }
                }
            } else {
                data.data?.let { uris += it }
            }
            if (uris.isNotEmpty()) handleSafExternalApkImport(uris)
            return
        }

        val uri = data.data ?: return
        when (requestCode) {
            REQ_IMPORT_AFMOD -> handleSafAfmodImport(uri)
            REQ_EXPORT_AFMOD -> handleSafAfmodExport(uri)
            REQ_EXPORT_DIAG -> handleSafDiagExport(uri)
            REQ_IMPORT_TARGET_DESC -> handleSafTargetDescriptorImport(uri)
            REQ_EXPORT_INSPECT_REPORT -> handleSafInspectReportExport(uri)
        }
    }

    private fun queryDisplayName(uri: Uri, fallback: String): String {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                if (c.moveToFirst()) c.getString(0) else null
            }
        }.getOrNull()?.takeIf { it.isNotBlank() } ?: fallback
    }

    private fun handleSafExternalApkImport(uris: List<Uri>) {
        loadingOverlay.show(
            "Mengimpor Paket APK",
            "Membaca paket APK...",
            0.45f
        )
        executor.execute {
            val tmpDir = File(cacheDir, "import_ext_${System.currentTimeMillis()}")
            tmpDir.mkdirs()
            try {
                val copied = uris.mapIndexed { idx, uri ->
                    val rawName = queryDisplayName(uri, "split_$idx.apk").replace(Regex("[^a-zA-Z0-9._-]"), "_")
                    val dst = File(tmpDir, rawName)
                    contentResolver.openInputStream(uri)?.use { input ->
                        dst.outputStream().use { out -> input.copyTo(out) }
                    } ?: error("Gagal membaca file '$rawName'.")
                    dst
                }

                val res = if (copied.size == 1) {
                    offlineLibraryStore.importBundleFile(copied.first())
                } else {
                    offlineLibraryStore.importSplitFiles(copied)
                }

                LibraryAppScanner.clearCacheFor(res.entry.packageName)
                historyStore.append(
                    action = "IMPORT_APK",
                    targetPackage = res.entry.packageName,
                    summary = "${res.entry.sourceFormat} (${res.entry.splitCount} APK, v${res.entry.versionName})"
                )
                logLine(
                    "IMPORT_APK_OK pkg=${res.entry.packageName} format=${res.entry.sourceFormat} " +
                        "splits=${res.entry.splitCount} abis=${res.entry.abis}"
                )

                runOnUiThread {
                    loadingOverlay.dismiss()
                    activeTab = NavTab.LIBRARY
                    selectedLibraryPkg = res.entry.packageName
                    historyFocusPkg = res.entry.packageName
                    showBanner(
                        "${res.entry.displayName} (${res.entry.splitCount} APK) diimpor.",
                        palette.emeraldFg,
                        R.drawable.ic_check_circle
                    )
                    refreshLibrary(deepPkg = res.entry.packageName)
                }
            } catch (e: Exception) {
                logLine("IMPORT_APK_ERR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Gagal mengimpor APK: ${e.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            } finally {
                tmpDir.deleteRecursively()
            }
        }
    }

    private fun promptSavePresetProfile(targetPkg: String, enabledMap: Map<String, Int>) {
        val et = EditText(this).apply {
            hint = "Nama preset"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Simpan Preset")
            .setMessage("Simpan ${enabledMap.size} modul aktif untuk ${displayNameForPkg(targetPkg)}.")
            .setView(et)
            .setPositiveButton("Simpan") { _, _ ->
                val name = et.text.toString().trim().ifEmpty { "Preset ${enabledMap.size} Modul" }
                profileStore.saveProfile(name, targetPkg, enabledMap)
                showBanner("Preset '$name' tersimpan.", palette.emeraldFg, R.drawable.ic_check_circle)
                renderActiveTab()
            }
            .setNegativeButton("Batal", null)
            .show()
    }

    private fun applyPresetProfile(prof: ModulePresetProfile) {
        val allForTarget = registryStore.listRecords().filter { it.targetPackage == prof.targetPackage }
        for (rec in allForTarget) {
            val shouldEnable = prof.enabledModules[rec.moduleId] == rec.versionCode
            registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, shouldEnable)
        }
        showBanner("Preset '${prof.name}' diterapkan.", palette.infoFg, R.drawable.ic_spark_forge)
        refreshLibrary(deepPkg = prof.targetPackage)
    }

    private fun handleSafTargetDescriptorImport(uri: Uri) {
        loadingOverlay.show("Memverifikasi Target", "Memvalidasi .aftarget / .target.json...", 0.5f)
        executor.execute {
            runCatching {
                val raw = contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: error("Gagal membaca file target.")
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
                        LibraryAppScanner.clearCacheFor(desc.packageName)
                        historyStore.append(
                            action = "REGISTER_TARGET_PACK",
                            targetPackage = desc.packageName,
                            summary = "${desc.displayName} (${sig.trustLevel})",
                            outputSha256 = verified.archiveSha256
                        )
                        logLine("AFTARGET_REGISTERED: ${desc.packageName} trust=${sig.trustLevel}")
                        runOnUiThread {
                            loadingOverlay.dismiss()
                            showBanner("Target ${desc.displayName} terdaftar.", palette.emeraldFg, R.drawable.ic_check_circle)
                            refreshLibrary(deepPkg = desc.packageName)
                        }
                    } else {
                        runOnUiThread {
                            loadingOverlay.dismiss()
                            AlertDialog.Builder(this)
                                .setTitle("Setujui Penerbit Target?")
                                .setMessage(
                                    "Target: ${verified.descriptor.displayName} (${verified.descriptor.packageName})\n" +
                                        "Kunci Penerbit:\n${sig.publisherKeySha256}\n\n" +
                                        "Setujui penerbit dan daftarkan target ini?"
                                )
                                .setPositiveButton("Setujui") { _, _ ->
                                    executor.execute {
                                        trustStore.pinPublisherFingerprint(sig.publisherKeySha256)
                                        val desc = targetRegistryStore.registerDescriptor(verified.descriptor)
                                        LibraryAppScanner.clearCacheFor(desc.packageName)
                                        historyStore.append("REGISTER_TARGET_PACK", desc.packageName, desc.displayName, outputSha256 = verified.archiveSha256)
                                        runOnUiThread {
                                            showBanner("Target ${desc.displayName} terdaftar.", palette.emeraldFg, R.drawable.ic_check_circle)
                                            refreshLibrary(deepPkg = desc.packageName)
                                        }
                                    }
                                }
                                .setNegativeButton("Batal", null)
                                .show()
                        }
                    }
                } else {
                    val desc = targetRegistryStore.importDescriptorJson(raw)
                    LibraryAppScanner.clearCacheFor(desc.packageName)
                    historyStore.append(
                        action = "REGISTER_TARGET",
                        targetPackage = desc.packageName,
                        summary = "${desc.displayName} (${desc.authorizationBasis.name})"
                    )
                    logLine("TARGET_REGISTERED: ${desc.packageName} (${desc.displayName}, basis=${desc.authorizationBasis})")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        showBanner("Target ${desc.displayName} terdaftar.", palette.emeraldFg, R.drawable.ic_check_circle)
                        refreshLibrary(deepPkg = desc.packageName)
                    }
                }
            }.onFailure { err ->
                logLine("TARGET_IMPORT_REJECTED: ${err.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Target ditolak: ${err.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    private fun handleSafAfmodImport(uri: Uri) {
        loadingOverlay.show("Memverifikasi Modul", "Memeriksa integritas .afmod...", 0.5f)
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
                        "${m.name} v${m.version}",
                        listOf(m.moduleId),
                        preview.archiveSha256
                    )
                    logLine("IMPORT_OK: ${m.moduleId} v${m.version} (${sig.trustLevel}) for ${m.targetPackage}")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        val targetLabel = displayNameForPkg(m.targetPackage)
                        showBanner("${m.name} v${m.version} ditambahkan untuk $targetLabel.", palette.emeraldFg, R.drawable.ic_check_circle)
                        refreshLibrary(deepPkg = m.targetPackage)
                    }
                } else {
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        AlertDialog.Builder(this)
                            .setTitle("Setujui Penerbit Modul?")
                            .setMessage(
                                "Modul: ${m.name} v${m.version}\n" +
                                    "Pembuat: ${m.author}\n" +
                                    "Target: ${displayNameForPkg(m.targetPackage)}\n\n" +
                                    "Kunci Penerbit:\n${sig.publisherKeySha256}\n\n" +
                                    "Setujui hanya jika Anda memercayai sumber modul ini."
                            )
                            .setPositiveButton("Setujui & Impor") { _, _ ->
                                executor.execute {
                                    trustStore.pinPublisherFingerprint(sig.publisherKeySha256)
                                    registryStore.importAfmod(rawBytes, autoEnable = true, requireTrustedPublisher = true)
                                    historyStore.append(
                                        "IMPORT_AFMOD",
                                        m.targetPackage,
                                        "${m.name} v${m.version}",
                                        listOf(m.moduleId),
                                        preview.archiveSha256
                                    )
                                    runOnUiThread {
                                        showBanner("${m.name} ditambahkan.", palette.emeraldFg, R.drawable.ic_check_circle)
                                        refreshLibrary(deepPkg = m.targetPackage)
                                    }
                                }
                            }
                            .setNegativeButton("Batal", null)
                            .show()
                    }
                }
            } catch (e: Exception) {
                logLine("IMPORT_REJECTED: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Modul ditolak: ${e.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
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
                    showBanner("${rec.name} diekspor.", palette.emeraldFg, R.drawable.ic_check_circle)
                }
            }.onFailure {
                logLine("EXPORT_AFMOD_ERR: ${it.message}")
                runOnUiThread {
                    showBanner("Gagal mengekspor modul.", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    private fun handleSafInspectReportExport(uri: Uri) {
        val pending = pendingInspectExport ?: return
        pendingInspectExport = null
        val (entry, format) = pending
        val insp = entry.inspection ?: return
        executor.execute {
            runCatching {
                val modLines = entry.matchSummary.matches.map { m ->
                    "${m.record.name} v${m.record.version} [${m.state.label}] — ${m.reason}"
                }
                val content = ApkInspectionReportExporter.format(
                    format = format,
                    displayName = entry.displayName,
                    report = insp,
                    evaluation = entry.evaluation,
                    matchedModuleSummaries = modLines
                )
                contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray(StandardCharsets.UTF_8)) }
                logLine("EXPORT_INSPECT_OK pkg=${entry.packageName} format=${format.extension}")
                runOnUiThread {
                    showBanner(
                        "Laporan .${format.extension} ${entry.displayName} tersimpan.",
                        palette.emeraldFg,
                        R.drawable.ic_check_circle
                    )
                }
            }.onFailure { err ->
                logLine("EXPORT_INSPECT_ERR: ${err.message}")
                runOnUiThread {
                    showBanner("Gagal mengekspor laporan: ${err.message}", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    private fun handleSafDiagExport(uri: Uri) {
        executor.execute {
            runCatching {
                val fullReport = buildString {
                    appendLine("=== Asa Forge Diagnostics Export ===")
                    appendLine("Launcher: $packageName v$APP_VERSION (code $APP_VERSION_CODE) | SHA-256: $launcherApkSha")
                    appendLine("Device: Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) | ABI: ${Build.SUPPORTED_ABIS.joinToString()}")
                    appendLine("Local Signer SHA-256: $localTargetSignerSha")
                    appendLine()
                    append(diagBuffer.toString())
                }
                contentResolver.openOutputStream(uri)?.use { it.write(fullReport.toByteArray(StandardCharsets.UTF_8)) }
                logLine("EXPORT_DIAG_OK")
                runOnUiThread {
                    showBanner("Log diagnostik tersimpan.", palette.emeraldFg, R.drawable.ic_check_circle)
                }
            }.onFailure {
                logLine("EXPORT_DIAG_ERR: ${it.message}")
                runOnUiThread {
                    showBanner("Gagal mengekspor log.", palette.roseFg, R.drawable.ic_info, BANNER_ERROR_DISMISS_MS)
                }
            }
        }
    }

    // ==================== COLOR, BANNER TIMER & UI HELPERS ====================
    private fun statusSortRank(s: TargetStatus): Int = when (s) {
        TargetStatus.SUPPORTED -> 0
        TargetStatus.AUTHORIZATION_REQUIRED -> 1
        TargetStatus.UNSUPPORTED -> 2
        TargetStatus.INCOMPATIBLE -> 3
        TargetStatus.TECHNICALLY_BLOCKED -> 4
        TargetStatus.POLICY_DENIED -> 5
    }

    private fun colorsForTargetStatus(status: TargetStatus): Pair<Int, Int> = when (status) {
        TargetStatus.SUPPORTED -> palette.emeraldFg to palette.emeraldBg
        TargetStatus.UNSUPPORTED -> palette.neutralPillFg to palette.neutralPillBg
        TargetStatus.INCOMPATIBLE -> palette.amberFg to palette.amberBg
        TargetStatus.AUTHORIZATION_REQUIRED -> palette.amberFg to palette.amberBg
        TargetStatus.TECHNICALLY_BLOCKED -> palette.roseFg to palette.roseBg
        TargetStatus.POLICY_DENIED -> palette.roseFg to palette.roseBg
    }

    private fun colorsForMatchState(state: ModuleMatchState): Pair<Int, Int> = when (state) {
        ModuleMatchState.ACTIVE -> palette.emeraldFg to palette.emeraldBg
        ModuleMatchState.UPDATE_AVAILABLE -> palette.amberFg to palette.amberBg
        ModuleMatchState.COMPATIBLE -> palette.infoFg to palette.infoBg
        ModuleMatchState.INCOMPATIBLE -> palette.amberFg to palette.amberBg
        ModuleMatchState.BLOCKED -> palette.roseFg to palette.roseBg
    }

    internal fun showBanner(
        message: String,
        accentColor: Int,
        iconRes: Int,
        durationMs: Long = BANNER_AUTO_DISMISS_MS
    ) {
        statusBannerBox.removeCallbacks(hideBannerRunnable)
        statusBannerBox.animate().cancel()
        statusBannerIcon.setImageResource(iconRes)
        statusBannerIcon.setColorFilter(accentColor)
        statusBannerText.text = message
        statusBannerBox.background = roundedBox(palette.surfaceCard, accentColor, 12)
        statusBannerBox.alpha = 1f
        statusBannerBox.visibility = View.VISIBLE
        statusBannerBox.postDelayed(hideBannerRunnable, durationMs)
    }

    private fun dismissBannerAnimated() {
        if (statusBannerBox.visibility != View.VISIBLE) return
        statusBannerBox.animate()
            .alpha(0f)
            .setDuration(200L)
            .withEndAction {
                statusBannerBox.visibility = View.GONE
                statusBannerBox.alpha = 1f
            }
            .start()
    }

    private fun dismissBannerImmediately() {
        statusBannerBox.removeCallbacks(hideBannerRunnable)
        statusBannerBox.animate().cancel()
        statusBannerBox.visibility = View.GONE
        statusBannerBox.alpha = 1f
    }

    private fun logLine(line: String) {
        Log.i(TAG, line)
        synchronized(diagBuffer) { diagBuffer.append(line).append('\n') }
        runOnUiThread {
            if (activeTab == NavTab.SETTINGS && showRawConsoleLog && DeveloperModePrefs.isDeveloperModeEnabled(this)) {
                renderActiveTab()
            }
        }
    }

    private fun sectionHeader(title: String): TextView = TextView(this).apply {
        text = title
        textSize = 10.5f
        letterSpacing = 0.08f
        setTypeface(null, Typeface.BOLD)
        setTextColor(palette.textMuted)
        setPadding(dp(4), dp(4), 0, dp(7))
    }

    private fun makeCard(): LinearLayout = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(dp(15), dp(14), dp(15), dp(14))
        background = roundedBox(palette.surfaceCard, palette.strokeSubtle, 16)
        layoutParams = marginBottom(12)
    }

    private fun statusPill(label: String, fgColor: Int, bgColor: Int): TextView = TextView(this).apply {
        text = label
        textSize = 10.5f
        setTypeface(null, Typeface.BOLD)
        setTextColor(fgColor)
        setPadding(dp(9), dp(3), dp(9), dp(3))
        background = roundedBox(bgColor, bgColor, 18)
    }

    private fun themedSwitch(checked: Boolean, onChange: (Boolean) -> Unit): Switch = Switch(this).apply {
        isChecked = checked
        thumbTintList = ColorStateList.valueOf(if (checked) palette.violetPrimary else palette.textMuted)
        trackTintList = ColorStateList.valueOf(if (checked) palette.surfaceActive else palette.strokeSubtle)
        setOnCheckedChangeListener { _, isCheckedNow -> onChange(isCheckedNow) }
    }

    private fun primaryPillButton(label: String, iconRes: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(12), dp(8), dp(13), dp(8))
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(palette.violetPrimary, palette.violetPrimaryEnd)
            ).apply { cornerRadius = dp(12).toFloat() }
            addView(tintedIcon(iconRes, palette.onPrimary, 14).apply {
                layoutParams = LinearLayout.LayoutParams(dp(14), dp(14)).apply { marginEnd = dp(5) }
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                textSize = 12f
                setTypeface(null, Typeface.BOLD)
                setTextColor(palette.onPrimary)
            })
            setOnClickListener { onClick() }
        }

    private fun filterChip(
        label: String,
        selected: Boolean,
        accentText: Int? = null,
        onClick: () -> Unit
    ): TextView = TextView(this).apply {
        text = label
        textSize = 11.5f
        setTypeface(null, if (selected) Typeface.BOLD else Typeface.NORMAL)
        setTextColor(
            when {
                selected -> if (palette.isDark) palette.textPrimary else palette.violetPrimary
                accentText != null -> accentText
                else -> palette.textSecondary
            }
        )
        setPadding(dp(12), dp(7), dp(12), dp(7))
        background = if (selected) {
            roundedBox(palette.surfaceActive, palette.violetPrimary, 10)
        } else {
            roundedBox(palette.surfaceCard, palette.strokeSubtle, 10)
        }
        layoutParams = LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { marginEnd = dp(7) }
        setOnClickListener { onClick() }
    }

    private fun primaryActionButton(label: String, iconRes: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(12), dp(16), dp(12))
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(palette.violetPrimary, palette.violetPrimaryEnd)
            ).apply { cornerRadius = dp(13).toFloat() }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(4); bottomMargin = dp(6) }

            addView(tintedIcon(iconRes, palette.onPrimary, 17).apply {
                layoutParams = LinearLayout.LayoutParams(dp(17), dp(17)).apply { marginEnd = dp(8) }
            })
            addView(TextView(this@MainActivity).apply {
                text = label
                textSize = 13.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(palette.onPrimary)
            })
            setOnClickListener { onClick() }
        }

    private fun secondaryActionButton(label: String, iconRes: Int, accentColor: Int, onClick: () -> Unit): LinearLayout =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(dp(14), dp(10), dp(14), dp(10))
            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 12)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = dp(6) }

            addView(tintedIcon(iconRes, accentColor, 16).apply {
                layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply { marginEnd = dp(8) }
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
            setPadding(dp(10), dp(6), dp(11), dp(6))
            background = roundedBox(palette.surfaceElevated, palette.strokeSubtle, 10)
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = dp(8) }

            addView(tintedIcon(iconRes, color, 13).apply {
                layoutParams = LinearLayout.LayoutParams(dp(13), dp(13)).apply { marginEnd = dp(5) }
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
            setTextColor(palette.textMuted)
            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
        })
        addView(TextView(this@MainActivity).apply {
            text = value
            textSize = 12f
            setTypeface(null, Typeface.BOLD)
            setTextColor(palette.textPrimary)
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
