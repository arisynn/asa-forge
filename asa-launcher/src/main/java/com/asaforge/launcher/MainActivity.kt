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
import android.provider.OpenableColumns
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
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.CleanBaselineVault
import com.asaforge.core.split.OfflineLibraryStore
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.SignedTargetPack
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.policy.TargetProfile
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.launcher.security.KeystorePassphraseVault
import com.asaforge.launcher.ui.AsaLoadingOverlay
import com.asaforge.launcher.ui.AsaSplashOverlay
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.registry.MatchedModuleEntry
import com.asaforge.module.registry.ModuleMatchState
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
        private const val APP_VERSION_CODE = 210
        private const val REQ_IMPORT_AFMOD = 4001
        private const val REQ_EXPORT_AFMOD = 4002
        private const val REQ_EXPORT_DIAG = 4003
        private const val REQ_IMPORT_TARGET_DESC = 4004
        private const val REQ_IMPORT_EXTERNAL_APK = 4005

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
        LIBRARY("Library", R.drawable.ic_nav_apps),
        MODULES("Modules", R.drawable.ic_nav_modules),
        HISTORY("History", R.drawable.ic_nav_history),
        SETTINGS("Settings", R.drawable.ic_nav_diagnostics)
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
    private lateinit var offlineLibraryStore: OfflineLibraryStore
    private lateinit var baselineVaultRoot: File

    private lateinit var rootFrame: FrameLayout
    private lateinit var loadingOverlay: AsaLoadingOverlay
    private lateinit var statusBannerBox: LinearLayout
    private lateinit var statusBannerIcon: ImageView
    private lateinit var statusBannerText: TextView
    private lateinit var tabContentContainer: LinearLayout
    private lateinit var navTabViews: Map<NavTab, NavTabViews>

    private var activeTab: NavTab = NavTab.LIBRARY
    private var selectedLibraryPkg: String? = null
    private var historyFocusPkg: String? = null
    private var librarySearchQuery: String = ""
    private var libraryFilter: LibraryFilter = LibraryFilter.ALL
    private var librarySort: LibrarySort = LibrarySort.COMPATIBLE_FIRST
    private var moduleSearchQuery: String = ""
    private var moduleFilterKey: String = "ALL"

    @Volatile
    private var libraryEntries: List<LibraryAppEntry> = emptyList()
    private var launcherApkSha: String = "..."
    private var localTargetSignerSha: String = "..."
    private var showRawConsoleLog: Boolean = false
    private val diagBuffer = StringBuilder("Asa Forge v$APP_VERSION (code $APP_VERSION_CODE) initialized (Offline • Non-Root).\n")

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
                        showBanner("Aplikasi berhasil dipasang!", EMERALD_OK, R.drawable.ic_check_circle)
                        toast("Pemasangan berhasil!")
                        val pkg = selectedLibraryPkg
                        executor.execute {
                            if (pkg != null) {
                                savedOutputDirFor(pkg).deleteRecursively()
                                LibraryAppScanner.clearCacheFor(pkg)
                                historyStore.append(
                                    action = "INSTALL_SESSION",
                                    targetPackage = pkg,
                                    summary = "Pemasangan ${displayNameForPkg(pkg)} selesai"
                                )
                            }
                            refreshLibrary(deepPkg = pkg)
                        }
                    }
                    msg.contains("Waiting for user confirmation") -> {
                        loadingOverlay.dismiss()
                        showBanner("Konfirmasi pemasangan pada pop-up sistem Android...", CYAN_INFO, R.drawable.ic_download)
                    }
                    msg.contains("INSTALL_FAILED") -> {
                        loadingOverlay.dismiss()
                        val friendly = when {
                            msg.contains("UPDATE_INCOMPATIBLE") ->
                                "Tanda tangan berbeda — hapus versi lama dulu secara manual lalu pasang kembali."
                            msg.contains("ABORTED") ->
                                "Pemasangan dibatalkan oleh pengguna."
                            else ->
                                "Pemasangan gagal. Aktifkan Developer Mode di Settings untuk detail log."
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

        // Minimalist Branded Top App Bar (Preserves Asa Forge SVG Logo & Tagline)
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

        headerRow.addView(LinearLayout(this).apply {
            gravity = Gravity.CENTER
            background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 12)
            layoutParams = LinearLayout.LayoutParams(dp(38), dp(38))
            addView(tintedIcon(R.drawable.ic_refresh, LILAC_SOFT, 18))
            setOnClickListener {
                selectedLibraryPkg?.let { LibraryAppScanner.clearCacheFor(it) }
                refreshLibrary(deepPkg = selectedLibraryPkg)
                toast("Library diperbarui")
            }
        })
        mainShell.addView(headerRow)

        // Live Dismissible Status Banner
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

        // Bottom Navigation Dock: Library | Modules | History | Settings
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
                    if (tab == NavTab.LIBRARY && activeTab == NavTab.LIBRARY) {
                        selectedLibraryPkg = null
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
        AsaSplashOverlay.attachAndPlay(this, rootFrame)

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

    override fun onResume() {
        super.onResume()
        refreshLibrary(deepPkg = selectedLibraryPkg)
    }

    @Deprecated("Standard Activity back handler")
    override fun onBackPressed() {
        if (activeTab == NavTab.LIBRARY && selectedLibraryPkg != null) {
            selectedLibraryPkg = null
            renderActiveTab()
            return
        }
        @Suppress("DEPRECATION")
        super.onBackPressed()
    }

    override fun onDestroy() {
        InstallResultReceiver.onStatusMessage = null
        loadingOverlay.dismiss()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun savedOutputDirFor(pkg: String): File = File(filesDir, "patched_outputs/$pkg")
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
                    deepInspectPackage = deepPkg
                )
                libraryEntries = scanned
                runOnUiThread { renderActiveTab() }
            }.onFailure { err ->
                logLine("Library scan warning: ${err.message}")
            }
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
            NavTab.LIBRARY -> renderLibraryTab()
            NavTab.MODULES -> renderModulesTab()
            NavTab.HISTORY -> renderHistoryTab()
            NavTab.SETTINGS -> renderSettingsTab()
        }
    }

    // ==================== TAB 1: PRODUCTION APPLICATION LIBRARY ====================
    private fun renderLibraryTab() {
        val detailPkg = selectedLibraryPkg
        if (detailPkg != null) {
            val entry = libraryEntries.firstOrNull { it.packageName == detailPkg }
            if (entry != null) {
                renderLibraryAppDetail(entry)
                return
            } else {
                selectedLibraryPkg = null
            }
        }

        // Top Bar: Title + Import External APK/APKS/XAPK/Multi-Split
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
                    letterSpacing = 0.1f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_MUTED)
                })
                addView(TextView(this@MainActivity).apply {
                    val devBadge = if (DeveloperModePrefs.isDeveloperModeEnabled(this@MainActivity)) " • Dev Mode" else ""
                    text = "${libraryEntries.size} aplikasi & paket$devBadge"
                    textSize = 12f
                    setTextColor(TEXT_SECONDARY)
                })
            })

            addView(iconChip("Import APK", R.drawable.ic_plus_circle, LILAC_SOFT) {
                launchExternalApkImportPicker()
            }.apply {
                (layoutParams as LinearLayout.LayoutParams).marginEnd = 0
                background = roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 12)
            })
        })

        // Search Bar
        val searchBox = EditText(this).apply {
            hint = "Cari aplikasi, game, atau package name..."
            setHintTextColor(TEXT_MUTED)
            setTextColor(TEXT_PRIMARY)
            setText(librarySearchQuery)
            textSize = 13f
            isSingleLine = true
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 13)
            setOnEditorActionListener { v, _, _ ->
                librarySearchQuery = v.text.toString().trim()
                renderActiveTab()
                true
            }
        }
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(8)
            addView(searchBox.apply {
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(6)
                }
            })
            addView(iconChip(if (librarySearchQuery.isBlank()) "Cari" else "Reset", R.drawable.ic_refresh, LILAC_SOFT) {
                librarySearchQuery = if (librarySearchQuery.isBlank()) searchBox.text.toString().trim() else ""
                renderActiveTab()
            }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
        })

        // Filter & Sort Chips
        val filterScroll = HorizontalScrollView(this).apply {
            isHorizontalScrollBarEnabled = false
            layoutParams = marginBottom(10)
        }
        val filterRow = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
        filterRow.addView(iconChip("Urut: ${librarySort.label}", R.drawable.ic_layers, CYAN_INFO) {
            val allSorts = LibrarySort.values()
            librarySort = allSorts[(librarySort.ordinal + 1) % allSorts.size]
            DeveloperModePrefs.setLibrarySort(this, librarySort)
            renderActiveTab()
        })
        for (flt in LibraryFilter.values()) {
            val isSel = (libraryFilter == flt)
            filterRow.addView(iconChip(flt.label, R.drawable.ic_nav_apps, if (isSel) VIOLET_GLOW else TEXT_SECONDARY) {
                libraryFilter = flt
                renderActiveTab()
            }.apply {
                if (isSel) background = roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 10)
            })
        }
        filterScroll.addView(filterRow)
        tabContentContainer.addView(filterScroll)

        // Apply Search, Filter & Sort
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
            tabContentContainer.addView(makeCard().apply {
                gravity = Gravity.CENTER_HORIZONTAL
                setPadding(dp(20), dp(28), dp(20), dp(28))
                addView(tintedIcon(R.drawable.ic_nav_apps, TEXT_MUTED, 32).apply {
                    layoutParams = LinearLayout.LayoutParams(dp(32), dp(32)).apply { bottomMargin = dp(10) }
                })
                addView(TextView(this@MainActivity).apply {
                    text = if (libraryEntries.isEmpty()) {
                        "Belum ada aplikasi di Library"
                    } else {
                        "Tidak ada aplikasi yang cocok dengan filter"
                    }
                    textSize = 14.5f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_PRIMARY)
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Ketuk 'Import APK' untuk mengimpor file .apk, .apks, .xapk, atau multi-split APK tanpa harus memasang lebih dulu."
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(6), 0, dp(12))
                })
                addView(primaryActionButton("Import APK / APKS / XAPK", R.drawable.ic_plus_circle) {
                    launchExternalApkImportPicker()
                })
            })
            return
        }

        // Render Application Cards
        for (entry in sorted) {
            tabContentContainer.addView(buildLibraryAppCard(entry))
        }
    }

    private fun buildLibraryAppCard(entry: LibraryAppEntry): LinearLayout = makeCard().apply {
        setPadding(dp(14), dp(13), dp(14), dp(13))
        val (stFg, stBg) = colorsForTargetStatus(entry.evaluation.status)

        addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL

            // Authentic App Icon Frame
            addView(FrameLayout(this@MainActivity).apply {
                background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 13)
                layoutParams = LinearLayout.LayoutParams(dp(46), dp(46)).apply { marginEnd = dp(12) }
                val iv = ImageView(this@MainActivity).apply {
                    if (entry.icon != null) {
                        setImageDrawable(entry.icon)
                        scaleType = ImageView.ScaleType.FIT_CENTER
                        setPadding(dp(4), dp(4), dp(4), dp(4))
                    } else {
                        setImageResource(if (entry.splitCount > 1) R.drawable.ic_layers else R.drawable.ic_smartphone)
                        setColorFilter(LILAC_SOFT)
                        setPadding(dp(11), dp(11), dp(11), dp(11))
                    }
                    layoutParams = FrameLayout.LayoutParams(
                        FrameLayout.LayoutParams.MATCH_PARENT,
                        FrameLayout.LayoutParams.MATCH_PARENT
                    )
                }
                addView(iv)
            })

            // App Name, Package, Version/ABI/Splits
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)

                addView(TextView(this@MainActivity).apply {
                    val tag = when {
                        entry.isBuiltInSandbox -> "  [Sandbox]"
                        !entry.isInstalled && entry.isImportedOffline -> "  [Imported]"
                        entry.isGame -> "  [Game]"
                        else -> ""
                    }
                    text = entry.displayName + tag
                    textSize = 14.5f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_PRIMARY)
                    maxLines = 1
                })
                addView(TextView(this@MainActivity).apply {
                    text = entry.packageName
                    textSize = 11f
                    setTextColor(TEXT_MUTED)
                    maxLines = 1
                })
                val abiTxt = if (entry.abis.isEmpty()) "noarch" else entry.abis.sorted().joinToString("/")
                val verTxt = if (entry.versionName.isNotBlank()) "v${entry.versionName}" else "v?"
                val splitTxt = if (entry.splitCount > 1) "${entry.splitCount} splits" else "1 APK"
                addView(TextView(this@MainActivity).apply {
                    text = "$verTxt  •  $abiTxt  •  $splitTxt"
                    textSize = 11f
                    setTextColor(TEXT_SECONDARY)
                    setPadding(0, dp(2), 0, 0)
                })
            })
        })

        // Status & Dynamic AFMOD Match Pills Row
        addView(LinearLayout(this@MainActivity).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(10), 0, 0)

            addView(statusPill(entry.evaluation.status.labelId, stFg, stBg).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { marginEnd = dp(6) }
            })

            val ms = entry.matchSummary
            if (ms.activeCount > 0) {
                addView(statusPill("${ms.activeCount} Active", EMERALD_OK, EMERALD_BG).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(6) }
                })
            }
            if (ms.updateAvailableCount > 0) {
                addView(statusPill("${ms.updateAvailableCount} Update", AMBER_WARN, AMBER_BG).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(6) }
                })
            } else if (ms.compatibleCount > 0) {
                addView(statusPill("${ms.compatibleCount} Compatible", CYAN_INFO, SURFACE_ELEVATED).apply {
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = dp(6) }
                })
            } else if (ms.totalCount > 0 && ms.activeCount == 0) {
                val lbl = if (ms.incompatibleCount > 0) "${ms.incompatibleCount} Incompatible" else "${ms.blockedCount} Blocked"
                addView(statusPill(lbl, ROSE_DANGER, ROSE_BG))
            }
        })

        setOnClickListener {
            selectedLibraryPkg = entry.packageName
            historyFocusPkg = entry.packageName
            renderActiveTab()
            // Trigger deep ApkInspector + IntegritySignalScanner on selection
            refreshLibrary(deepPkg = entry.packageName)
        }
    }

    // ==================== LIBRARY APP DETAIL (PRODUCTION USER FLOW) ====================
    private fun renderLibraryAppDetail(entry: LibraryAppEntry) {
        val pkg = entry.packageName
        val eval = entry.evaluation
        val insp = entry.inspection
        val (stFg, stBg) = colorsForTargetStatus(eval.status)

        // Top Navigation Bar: Back to Library + Re-Inspect
        tabContentContainer.addView(LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = marginBottom(10)
            addView(iconChip("← Library", R.drawable.ic_nav_apps, LILAC_SOFT) {
                selectedLibraryPkg = null
                renderActiveTab()
            })
            addView(iconChip("Inspeksi Ulang", R.drawable.ic_refresh, CYAN_INFO) {
                LibraryAppScanner.clearCacheFor(pkg)
                refreshLibrary(deepPkg = pkg)
                toast("Menginspeksi ulang ${entry.displayName}...")
            })
        })

        // 1. App Identity & Technical Metadata Card
        tabContentContainer.addView(makeCard().apply {
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                layoutParams = marginBottom(12)

                addView(FrameLayout(this@MainActivity).apply {
                    background = roundedBox(SURFACE_ELEVATED, VIOLET_PRIMARY, 14)
                    layoutParams = LinearLayout.LayoutParams(dp(52), dp(52)).apply { marginEnd = dp(12) }
                    addView(ImageView(this@MainActivity).apply {
                        if (entry.icon != null) {
                            setImageDrawable(entry.icon)
                            setPadding(dp(4), dp(4), dp(4), dp(4))
                        } else {
                            setImageResource(if (entry.splitCount > 1) R.drawable.ic_layers else R.drawable.ic_smartphone)
                            setColorFilter(LILAC_SOFT)
                            setPadding(dp(12), dp(12), dp(12), dp(12))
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
                        textSize = 17.5f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(TEXT_PRIMARY)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = pkg
                        textSize = 11.5f
                        setTextColor(TEXT_MUTED)
                    })
                    val origin = when {
                        entry.isInstalled && entry.isImportedOffline -> "Terpasang + APK Offline"
                        entry.isInstalled -> "Terpasang di Perangkat"
                        else -> "Impor Offline (${entry.sourceFormat}) — Belum Terpasang"
                    }
                    addView(TextView(this@MainActivity).apply {
                        text = origin
                        textSize = 11.5f
                        setTextColor(CYAN_INFO)
                        setPadding(0, dp(2), 0, 0)
                    })
                })
            })

            addView(statusPill("${eval.status.name} • ${eval.status.labelId}", stFg, stBg).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = dp(10) }
            })

            val verLabel = if (entry.versionName.isNotBlank()) "${entry.versionName} (code ${entry.versionCode})" else "N/A"
            val abiLabel = if (entry.abis.isEmpty()) "noarch / belum terdeteksi" else entry.abis.sorted().joinToString(", ")
            val splitComplete = insp?.splits?.any { it.isBase } ?: true
            val signerShort = insp?.signing?.signerCertSha256?.take(23)?.plus("...") ?: "Menunggu inspeksi..."
            addView(infoRow("Versi", verLabel))
            addView(infoRow("Arsitektur (ABI)", abiLabel))
            addView(infoRow("Kelengkapan Split", "${entry.splitCount} APK (${if (splitComplete) "Base lengkap" else "Tidak lengkap"})"))
            addView(infoRow("Signer APK", signerShort))
            addView(infoRow("Clean Baseline", if (entry.hasCleanBaseline) "Tersimpan" else "Belum ada"))

            // 4-Axis AsaGuard Assessment Box
            addView(LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(10), dp(12), dp(10))
                background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 12)
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(10) }

                addView(TextView(this@MainActivity).apply {
                    text = "Evaluasi 4-Sumbu AsaGuard"
                    textSize = 12f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(LILAC_SOFT)
                })
                addView(TextView(this@MainActivity).apply {
                    text = eval.primaryReason
                    textSize = 11.5f
                    setTextColor(TEXT_PRIMARY)
                    setPadding(0, dp(4), 0, dp(4))
                })
                val rtText = if (eval.runtimeTested) "Runtime diuji" else "Runtime belum diuji"
                addView(TextView(this@MainActivity).apply {
                    text = "Kebijakan: ${eval.policy.decision.name}\n" +
                        "Otorisasi: ${eval.authorization.status.name} (basis=${eval.authorization.basis?.name ?: "NONE"})\n" +
                        "Teknis: ${eval.technical.status.name} ($rtText)"
                    textSize = 10.5f
                    setTextColor(TEXT_SECONDARY)
                })
                if (eval.protectionIndications.isNotEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Indikasi Proteksi (Non-Blokir): " + eval.protectionIndications.joinToString(", ") { it.code }
                        textSize = 10.5f
                        setTextColor(CYAN_INFO)
                        setPadding(0, dp(5), 0, 0)
                    })
                }
                if (eval.verifiedBarriers.isNotEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Penghalang Terverifikasi: " + eval.verifiedBarriers.joinToString(", ") { "${it.code} (${it.stage.name})" }
                        textSize = 10.5f
                        setTextColor(ROSE_DANGER)
                        setPadding(0, dp(4), 0, 0)
                    })
                }
            })

            if (eval.status == TargetStatus.UNSUPPORTED) {
                addView(secondaryActionButton(
                    label = "Impor Target Pack (.aftarget / .target.json)",
                    iconRes = R.drawable.ic_plus_circle,
                    accentColor = LILAC_SOFT
                ) {
                    launchTargetDescriptorPicker()
                })
            }
        })

        // 2. Dynamic AFMOD Matching Card
        val matches = entry.matchSummary.matches
        tabContentContainer.addView(sectionHeader("DYNAMIC AFMOD MATCHING (${matches.size})"))
        tabContentContainer.addView(makeCard().apply {
            if (matches.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada modul .afmod untuk ${entry.displayName}."
                    textSize = 12.5f
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(2), 0, dp(8))
                })
            } else {
                for (m in matches) {
                    addView(buildMatchedModuleRow(m))
                }
            }

            // Per-Target Preset Profiles Row
            val allTargetRecs = registryStore.listRecords().filter { it.targetPackage == pkg }
            val enabledMap = allTargetRecs.filter { it.enabled }.associate { it.moduleId to it.versionCode }
            val savedProfiles = profileStore.listForTarget(pkg)
            if (allTargetRecs.isNotEmpty()) {
                val presetScroll = HorizontalScrollView(this@MainActivity).apply {
                    isHorizontalScrollBarEnabled = false
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { topMargin = dp(8); bottomMargin = dp(4) }
                }
                val presetRow = LinearLayout(this@MainActivity).apply { orientation = LinearLayout.HORIZONTAL }
                presetRow.addView(iconChip("Simpan Preset", R.drawable.ic_plus_circle, LILAC_SOFT) {
                    promptSavePresetProfile(pkg, enabledMap)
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

            addView(secondaryActionButton(
                label = "Impor Modul (.afmod)",
                iconRes = R.drawable.ic_plus_circle,
                accentColor = LILAC_SOFT
            ) {
                launchAfmodPicker()
            })
        })

        // 3. Production Action Bar: Patch & Sign -> Install -> Launch
        val enabledRecs = registryStore.listRecords().filter { it.targetPackage == pkg && it.enabled }
        val savedSignedDir = File(savedOutputDirFor(pkg), "signed")
        val hasSavedReady = File(savedSignedDir, "base.apk").exists()
        val hasSourceToPatch = entry.isInstalled || entry.isImportedOffline || entry.hasCleanBaseline
        val signerMatchesLocal = insp?.signing?.signerCertSha256.equals(localTargetSignerSha, ignoreCase = true)

        tabContentContainer.addView(sectionHeader("AKSI PRODUKSI"))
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
                    text = "Patch & Sign dinonaktifkan oleh AsaGuard (${eval.policy.decision.name}). Aplikasi tetap dapat diinspeksi secara baca-saja."
                    textSize = 11.5f
                    setTextColor(AMBER_WARN)
                    setPadding(0, dp(2), 0, dp(8))
                })
            } else if (enabledRecs.isEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Aktifkan atau impor minimal 1 modul .afmod yang kompatibel untuk membangun APK."
                    textSize = 11.5f
                    setTextColor(TEXT_SECONDARY)
                    setPadding(0, dp(2), 0, dp(8))
                })
            }

            if (hasSavedReady) {
                val needsUninstallFirst = entry.isInstalled && !signerMatchesLocal
                if (needsUninstallFirst) {
                    addView(secondaryActionButton(
                        label = "Langkah 1: Hapus Versi Asli (Konfirmasi Manual)",
                        iconRes = R.drawable.ic_trash,
                        accentColor = ROSE_DANGER
                    ) {
                        launchUninstall(pkg)
                    })
                }
                addView(primaryActionButton(
                    label = if (needsUninstallFirst) "Langkah 2: Install Hasil Patch" else "Install Hasil Patch",
                    iconRes = R.drawable.ic_download
                ) {
                    runInstallSaved(pkg)
                })
            }

            if (entry.isInstalled) {
                val launchIntent = packageManager.getLaunchIntentForPackage(pkg)
                if (launchIntent != null) {
                    addView(secondaryActionButton(
                        label = "Launch ${entry.displayName}",
                        iconRes = R.drawable.ic_spark_forge,
                        accentColor = EMERALD_OK
                    ) {
                        startActivity(launchIntent)
                    })
                }
                addView(secondaryActionButton(
                    label = "Hapus Aplikasi",
                    iconRes = R.drawable.ic_trash,
                    accentColor = ROSE_DANGER
                ) {
                    launchUninstall(pkg)
                })
            }

            if (entry.isImportedOffline) {
                addView(secondaryActionButton(
                    label = "Hapus Paket Impor dari Library Offline",
                    iconRes = R.drawable.ic_trash,
                    accentColor = TEXT_SECONDARY
                ) {
                    offlineLibraryStore.removeEntry(pkg)
                    LibraryAppScanner.clearCacheFor(pkg)
                    if (!entry.isInstalled) selectedLibraryPkg = null
                    showBanner("Paket impor ${entry.displayName} dihapus dari Library.", TEXT_SECONDARY, R.drawable.ic_trash)
                    refreshLibrary(deepPkg = selectedLibraryPkg)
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
            background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 12)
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
                        setTextColor(TEXT_PRIMARY)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "${rec.author}  •  API v${m.minAsaApiVersion}" +
                            (m.maxAsaApiVersion?.let { "..v$it" } ?: "") +
                            "  •  ${m.supportedAbis.joinToString("/")}"
                        textSize = 10.5f
                        setTextColor(TEXT_MUTED)
                    })
                })

                val canToggle = m.state == ModuleMatchState.ACTIVE ||
                    m.state == ModuleMatchState.COMPATIBLE ||
                    m.state == ModuleMatchState.UPDATE_AVAILABLE
                if (canToggle) {
                    addView(Switch(this@MainActivity).apply {
                        isChecked = rec.enabled
                        thumbTintList = ColorStateList.valueOf(if (rec.enabled) VIOLET_GLOW else TEXT_MUTED)
                        trackTintList = ColorStateList.valueOf(if (rec.enabled) SURFACE_ACTIVE else STROKE_SUBTLE)
                        setOnCheckedChangeListener { _, checked ->
                            registryStore.setModuleEnabled(rec.moduleId, rec.versionCode, checked)
                            showBanner(
                                "${rec.name} ${if (checked) "dipilih" else "dinonaktifkan"} — ketuk Patch & Sign untuk menerapkan.",
                                if (checked) VIOLET_GLOW else TEXT_SECONDARY,
                                R.drawable.ic_spark_forge
                            )
                            refreshLibrary(deepPkg = rec.targetPackage)
                        }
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
                addView(TextView(this@MainActivity).apply {
                    text = m.reason
                    textSize = 10.5f
                    setTextColor(TEXT_SECONDARY)
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                })
            })
        }
    }

    // ==================== TAB 2: MODULES ====================
    private fun renderModulesTab() {
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Koleksi Modul (.afmod)"
                textSize = 16.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Modul dicocokkan otomatis ke aplikasi target berdasarkan package, versi, ABI, API, dan AsaGuard tanpa rebuild launcher."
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
                    text = "Ketuk Impor Modul di atas untuk memilih file .afmod dari penyimpanan."
                    textSize = 12f
                    gravity = Gravity.CENTER
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(6), 0, 0)
                })
            })
            return
        }

        val searchBox = EditText(this).apply {
            hint = "Cari modul berdasarkan nama, target, atau pembuat..."
            setHintTextColor(TEXT_MUTED)
            setTextColor(TEXT_PRIMARY)
            setText(moduleSearchQuery)
            textSize = 13f
            isSingleLine = true
            setPadding(dp(14), dp(11), dp(14), dp(11))
            background = roundedBox(SURFACE_CARD, STROKE_SUBTLE, 13)
            setOnEditorActionListener { v, _, _ ->
                moduleSearchQuery = v.text.toString().trim()
                renderActiveTab()
                true
            }
        }
        tabContentContainer.addView(LinearLayout(this).apply {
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
            }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
        })

        // Dynamic target filter chips derived strictly from imported modules (zero hardcoded packages!)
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
            val active = (moduleFilterKey == key)
            filterRow.addView(iconChip(lbl, R.drawable.ic_nav_modules, if (active) VIOLET_GLOW else TEXT_SECONDARY) {
                moduleFilterKey = key
                renderActiveTab()
            }.apply { if (active) background = roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 10) })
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
                rec.targetPackage.lowercase().contains(qLower) ||
                displayNameForPkg(rec.targetPackage).lowercase().contains(qLower)
            matchesFilter && matchesSearch
        }

        // Index live match states from scanned Library
        val matchByKey = mutableMapOf<String, MatchedModuleEntry>()
        for (entry in libraryEntries) {
            for (m in entry.matchSummary.matches) {
                matchByKey["${m.record.moduleId}@${m.record.versionCode}"] = m
            }
        }

        tabContentContainer.addView(sectionHeader("MODUL TERPASANG (${filteredRecords.size}/${allRecords.size})"))

        for (rec in filteredRecords) {
            val matched = matchByKey["${rec.moduleId}@${rec.versionCode}"]
            val matchState = matched?.state ?: ModuleMatchState.BLOCKED
            val (stateFg, stateBg) = colorsForMatchState(matchState)
            val stateText = matched?.state?.label ?: "Target Belum Di Library"
            val trustText = when (rec.trustLevel) {
                PublisherTrustLevel.TRUSTED_BUILTIN -> "Resmi"
                PublisherTrustLevel.TRUSTED_USER_PINNED -> "Disetujui"
                else -> "Tak Dikenal"
            }

            tabContentContainer.addView(makeCard().apply {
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
                            showBanner(
                                "${rec.name} ${if (checked) "diaktifkan" else "dinonaktifkan"}.",
                                if (checked) VIOLET_GLOW else TEXT_SECONDARY,
                                R.drawable.ic_spark_forge
                            )
                            refreshLibrary(deepPkg = rec.targetPackage)
                        }
                    })
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    setPadding(0, dp(10), 0, dp(10))
                    addView(statusPill(stateText, stateFg, stateBg).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(displayNameForPkg(rec.targetPackage), LILAC_SOFT, SURFACE_ELEVATED).apply {
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = dp(6) }
                    })
                    addView(statusPill(trustText, CYAN_INFO, SURFACE_ELEVATED))
                })

                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    addView(iconChip("Detail", R.drawable.ic_info, CYAN_INFO) { showModuleDetailsDialog(rec) })
                    addView(iconChip("Ekspor", R.drawable.ic_upload, LILAC_SOFT) { launchAfmodExport(rec) })
                    addView(iconChip("Hapus", R.drawable.ic_trash, ROSE_DANGER) {
                        registryStore.deleteModuleVersion(rec.moduleId, rec.versionCode)
                        logLine("Deleted ${rec.moduleId} v${rec.version}")
                        showBanner("${rec.name} v${rec.version} dihapus.", TEXT_SECONDARY, R.drawable.ic_trash)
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
                val sel = (pkg == activePkg)
                row.addView(iconChip(displayNameForPkg(pkg), R.drawable.ic_rotate_ccw, if (sel) VIOLET_GLOW else TEXT_SECONDARY) {
                    historyFocusPkg = pkg
                    renderActiveTab()
                }.apply { if (sel) background = roundedBox(SURFACE_ACTIVE, VIOLET_PRIMARY, 10) })
            }
            hScroll.addView(row)
            tabContentContainer.addView(hScroll)
        }

        if (activePkg != null) {
            val focusName = displayNameForPkg(activePkg)
            tabContentContainer.addView(sectionHeader("PEMULIHAN VERSI (${focusName.uppercase()})"))
            tabContentContainer.addView(makeCard().apply {
                addView(LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    layoutParams = marginBottom(8)
                    addView(tintedIcon(R.drawable.ic_rotate_ccw, AMBER_WARN, 18).apply {
                        layoutParams = LinearLayout.LayoutParams(dp(18), dp(18)).apply { marginEnd = dp(8) }
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "Pemulihan Cepat APK (Same-Signer Vault)"
                        textSize = 15f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(TEXT_PRIMARY)
                    })
                })
                addView(TextView(this@MainActivity).apply {
                    text = "Mengembalikan versi mod sebelumnya tidak menghapus data aplikasi. Kembali ke versi asli tanpa mod memerlukan konfirmasi hapus aplikasi."
                    textSize = 11.5f
                    setTextColor(TEXT_SECONDARY)
                    setPadding(0, 0, 0, dp(12))
                })

                val snapshots = rollbackManager.listSnapshots(activePkg)
                if (snapshots.isEmpty()) {
                    addView(TextView(this@MainActivity).apply {
                        text = "Belum ada cadangan versi untuk $focusName."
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

                            addView(iconChip("Pulihkan", R.drawable.ic_rotate_ccw, AMBER_WARN) {
                                restoreRollbackSnapshot(snap)
                            }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
                        })
                    }
                }

                if (CleanBaselineVault.hasBaseline(activePkg, baselineVaultRoot)) {
                    addView(secondaryActionButton(
                        label = "Kembalikan ke Versi Asli ($focusName)",
                        iconRes = R.drawable.ic_shield_lock,
                        accentColor = ROSE_DANGER
                    ) {
                        confirmCleanBaselineRestore(activePkg)
                    })
                }
            })
        }

        val entries = historyStore.listEntries()
        tabContentContainer.addView(sectionHeader("AKTIVITAS TERBARU"))
        if (entries.isEmpty()) {
            tabContentContainer.addView(makeCard().apply {
                addView(TextView(this@MainActivity).apply {
                    text = "Belum ada catatan aktivitas."
                    textSize = 12.5f
                    setTextColor(TEXT_MUTED)
                })
            })
        } else {
            val timelineCard = makeCard()
            for ((idx, e) in entries.take(20).withIndex()) {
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
                        LILAC_SOFT,
                        16
                    ).apply { layoutParams = LinearLayout.LayoutParams(dp(16), dp(16)).apply { marginEnd = dp(10) } })

                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                        addView(TextView(this@MainActivity).apply {
                            text = "${e.action}  •  ${displayNameForPkg(e.targetPackage)}"
                            textSize = 12.5f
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
                if (idx < entries.take(20).lastIndex) {
                    timelineCard.addView(View(this).apply {
                        setBackgroundColor(STROKE_SUBTLE)
                        layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(1))
                    })
                }
            }
            tabContentContainer.addView(timelineCard)
        }
    }

    // ==================== TAB 4: SETTINGS & HIDDEN DEVELOPER MODE ====================
    private fun renderSettingsTab() {
        // 1. Dynamic Target Registry Management
        tabContentContainer.addView(sectionHeader("DYNAMIC TARGET REGISTRY"))
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Dukungan Target Modular (.aftarget / .target.json)"
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Tambahkan kontrak kompatibilitas & otorisasi target baru tanpa rebuild Asa Forge."
                textSize = 11.5f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, dp(4), 0, dp(10))
            })
            addView(primaryActionButton(
                label = "Impor Target (.aftarget / .target.json)",
                iconRes = R.drawable.ic_plus_circle
            ) {
                launchTargetDescriptorPicker()
            })

            val externalDescs = targetRegistryStore.listAllDescriptors().filter { !it.builtIn }
            if (externalDescs.isNotEmpty()) {
                addView(TextView(this@MainActivity).apply {
                    text = "Target Eksternal Terdaftar (${externalDescs.size})"
                    textSize = 11f
                    setTypeface(null, Typeface.BOLD)
                    setTextColor(TEXT_MUTED)
                    setPadding(0, dp(8), 0, dp(4))
                })
                for (d in externalDescs) {
                    addView(LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        gravity = Gravity.CENTER_VERTICAL
                        setPadding(dp(10), dp(8), dp(10), dp(8))
                        background = roundedBox(SURFACE_ELEVATED, STROKE_SUBTLE, 11)
                        layoutParams = marginBottom(6)
                        addView(LinearLayout(this@MainActivity).apply {
                            orientation = LinearLayout.VERTICAL
                            layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                            addView(TextView(this@MainActivity).apply {
                                text = "${d.displayName} (${d.authorizationBasis.name})"
                                textSize = 12.5f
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
                            LibraryAppScanner.clearCacheFor(d.packageName)
                            showBanner("Target ${d.displayName} dihapus dari registry.", TEXT_SECONDARY, R.drawable.ic_info)
                            refreshLibrary(deepPkg = selectedLibraryPkg)
                        }.apply { (layoutParams as LinearLayout.LayoutParams).marginEnd = 0 })
                    })
                }
            }
        })

        // 2. Trusted Publishers Store
        val builtin = trustStore.getBuiltinFingerprints()
        val pinned = trustStore.getUserPinnedFingerprints()
        tabContentContainer.addView(sectionHeader("PENERBIT TEPERCAYA (ED25519)"))
        tabContentContainer.addView(makeCard().apply {
            addView(infoRow("Penerbit Resmi Bawaan", "${builtin.size} kunci Ed25519"))
            addView(infoRow("Penerbit Disetujui Pengguna", "${pinned.size} kunci"))
            for (fp in pinned) {
                addView(secondaryActionButton(
                    label = "Cabut Izin ${fp.take(17)}...",
                    iconRes = R.drawable.ic_trash,
                    accentColor = ROSE_DANGER
                ) {
                    trustStore.unpinPublisherFingerprint(fp)
                    logLine("Unpinned publisher $fp")
                    refreshLibrary(deepPkg = selectedLibraryPkg)
                })
            }
        })

        // 3. About Asa Forge
        tabContentContainer.addView(sectionHeader("TENTANG ASA FORGE"))
        tabContentContainer.addView(makeCard().apply {
            addView(TextView(this@MainActivity).apply {
                text = "Asa Forge v$APP_VERSION (code $APP_VERSION_CODE)"
                textSize = 15.5f
                setTypeface(null, Typeface.BOLD)
                setTextColor(TEXT_PRIMARY)
            })
            addView(TextView(this@MainActivity).apply {
                text = "Platform modular Android offline-first, non-root, dengan verifikasi kriptografi Ed25519 dan AsaGuard 4-sumbu."
                textSize = 11.5f
                setTextColor(TEXT_SECONDARY)
                setPadding(0, dp(4), 0, dp(10))
            })
            addView(infoRow("Sistem Perangkat", "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) • ${Build.SUPPORTED_ABIS.firstOrNull()}"))
            addView(infoRow("Privasi & Jaringan", "100% Offline (0 INTERNET, 0 QUERY_ALL_PACKAGES)"))
            addView(infoRow("ID Integritas APK", launcherApkSha.take(20) + "..."))
            addView(infoRow("Kunci Lokal Target", localTargetSignerSha.take(23) + "..."))
        })

        // 4. Hidden-by-Default Developer Mode (Sandboxes, Developer Console & Internal Diagnostics)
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
                        textSize = 15f
                        setTypeface(null, Typeface.BOLD)
                        setTextColor(TEXT_PRIMARY)
                    })
                    addView(TextView(this@MainActivity).apply {
                        text = "Menampilkan target sandbox internal di Library, konsol log teknis, dan ekspor diagnostik."
                        textSize = 11.5f
                        setTextColor(TEXT_SECONDARY)
                        setPadding(0, dp(2), dp(8), 0)
                    })
                })

                addView(Switch(this@MainActivity).apply {
                    isChecked = devEnabled
                    thumbTintList = ColorStateList.valueOf(if (devEnabled) VIOLET_GLOW else TEXT_MUTED)
                    trackTintList = ColorStateList.valueOf(if (devEnabled) SURFACE_ACTIVE else STROKE_SUBTLE)
                    setOnCheckedChangeListener { _, checked ->
                        DeveloperModePrefs.setDeveloperModeEnabled(this@MainActivity, checked)
                        if (!checked) {
                            showRawConsoleLog = false
                            if (selectedLibraryPkg != null && LibraryAppScanner.isBuiltInSandbox(selectedLibraryPkg!!)) {
                                selectedLibraryPkg = null
                            }
                        }
                        showBanner(
                            if (checked) "Developer Mode aktif (sandbox & diagnostik ditampilkan)." else "Developer Mode nonaktif (mode produksi bersih).",
                            if (checked) CYAN_INFO else TEXT_SECONDARY,
                            R.drawable.ic_info
                        )
                        refreshLibrary(deepPkg = selectedLibraryPkg)
                    }
                })
            })

            if (devEnabled) {
                addView(TextView(this@MainActivity).apply {
                    text = "Target sandbox internal kini muncul di tab Library dengan label [Sandbox]."
                    textSize = 11f
                    setTextColor(CYAN_INFO)
                    setPadding(0, dp(10), 0, dp(6))
                })
                addView(secondaryActionButton(
                    label = "Ekspor Log Diagnostik (.txt)",
                    iconRes = R.drawable.ic_upload,
                    accentColor = LILAC_SOFT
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
            }
        })
    }

    // ==================== CORE ACTIONS WITH ANIMATED AF LOADER ====================
    private fun runPatchForTarget(pkg: String) {
        val label = displayNameForPkg(pkg)
        loadingOverlay.show(
            title = "Memproses $label",
            subtitle = "Memverifikasi ulang modul & integritas APK...",
            progressFraction = 0.2f
        )

        executor.execute {
            try {
                logLine("\n=== Clean-Baseline Patch ($pkg) ===")
                val payloads = registryStore.loadVerifiedPayloadsForTarget(pkg)
                require(payloads.isNotEmpty()) { "Belum ada modul aktif untuk $label." }

                runOnUiThread {
                    loadingOverlay.update("Memproses $label", "Menyiapkan baseline bersih...", 0.42f)
                }

                val installed = InstalledPackageHelper.findInstalledSplitSet(this, pkg)
                val installedReport = installed?.let { ApkInspector.inspectSplitSet(it) }

                // Save same-signer snapshot when target is already patched with our local signer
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

                // Prefer installed baseline or existing Clean Baseline; fallback cleanly to imported OfflineLibraryStore!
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
                        "$label siap! Ketuk tombol Install Hasil Patch."
                    } else {
                        "$label siap! Hapus versi asli dulu (Langkah 1), lalu Install (Langkah 2)."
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
        val label = displayNameForPkg(pkg)
        loadingOverlay.show(
            title = "Memasang $label",
            subtitle = "Menyiapkan sesi pemasangan Android...",
            progressFraction = 0.55f
        )
        executor.execute {
            try {
                val signedDir = File(savedOutputDirFor(pkg), "signed")
                require(File(signedDir, "base.apk").exists()) {
                    "Belum ada hasil mod untuk $label. Ketuk Patch & Sign terlebih dulu."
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
        val label = displayNameForPkg(pkg)
        val currentlyInstalled = InstalledPackageHelper.findInstalledSplitSet(this, pkg) != null
        val builder = AlertDialog.Builder(this)
            .setTitle("Kembalikan $label ke Versi Asli?")
            .setMessage(
                "Ini akan memasang ulang APK asli tanpa mod.\n\n" +
                    "PERHATIAN: Karena kunci tanda tangan berbeda, Android mewajibkan menghapus versi mod terlebih dahulu, yang akan mereset data aplikasi $label."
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
            "Nama: ${rec.name}\nVersi: ${rec.version}\nTarget: ${displayNameForPkg(rec.targetPackage)}"
        } else {
            val m = parsed.manifest
            buildString {
                appendLine("Nama: ${m.name}")
                appendLine("Versi: ${m.version} (kode ${m.versionCode})")
                appendLine("Pembuat: ${m.author}")
                appendLine("Target: ${displayNameForPkg(m.targetPackage)} (${m.targetPackage})")
                appendLine("API: v${m.minAsaApiVersion}" + (m.maxAsaApiVersion?.let { "..v$it" } ?: ""))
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
            "Mendeteksi metadata, signer, ABI, dan kelengkapan split secara offline...",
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
                    summary = "Impor offline ${res.entry.sourceFormat} (${res.entry.splitCount} APK, v${res.entry.versionName})"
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
                        "${res.entry.displayName} (${res.entry.splitCount} APK) diimpor & siap diinspeksi!",
                        EMERALD_OK,
                        R.drawable.ic_check_circle
                    )
                    refreshLibrary(deepPkg = res.entry.packageName)
                }
            } catch (e: Exception) {
                logLine("IMPORT_APK_ERR: ${e.message}")
                runOnUiThread {
                    loadingOverlay.dismiss()
                    showBanner("Gagal mengimpor APK: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
                }
            } finally {
                tmpDir.deleteRecursively()
            }
        }
    }

    private fun promptSavePresetProfile(targetPkg: String, enabledMap: Map<String, Int>) {
        val et = EditText(this).apply {
            hint = "Contoh: Full Kit / Minimal"
            setSingleLine(true)
        }
        AlertDialog.Builder(this)
            .setTitle("Simpan Preset untuk ${displayNameForPkg(targetPkg)}")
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
        showBanner("Preset '${prof.name}' diterapkan — ketuk Patch & Sign untuk membangun ulang.", CYAN_INFO, R.drawable.ic_spark_forge)
        refreshLibrary(deepPkg = prof.targetPackage)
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
                        LibraryAppScanner.clearCacheFor(desc.packageName)
                        historyStore.append(
                            action = "REGISTER_TARGET_PACK",
                            targetPackage = desc.packageName,
                            summary = "Mendaftarkan .aftarget terverifikasi ${desc.displayName} (${sig.trustLevel})",
                            outputSha256 = verified.archiveSha256
                        )
                        logLine("AFTARGET_REGISTERED: ${desc.packageName} trust=${sig.trustLevel}")
                        runOnUiThread {
                            loadingOverlay.dismiss()
                            showBanner("Paket .aftarget resmi ${desc.displayName} terdaftar!", EMERALD_OK, R.drawable.ic_check_circle)
                            refreshLibrary(deepPkg = desc.packageName)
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
                                        LibraryAppScanner.clearCacheFor(desc.packageName)
                                        historyStore.append("REGISTER_TARGET_PACK", desc.packageName, "Menyetujui .aftarget ${desc.displayName}", outputSha256 = verified.archiveSha256)
                                        runOnUiThread {
                                            showBanner("Target ${desc.displayName} berhasil didaftarkan!", EMERALD_OK, R.drawable.ic_check_circle)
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
                        summary = "Mendaftarkan ${desc.displayName} (${desc.authorizationBasis.name})"
                    )
                    logLine("TARGET_REGISTERED: ${desc.packageName} (${desc.displayName}, basis=${desc.authorizationBasis})")
                    runOnUiThread {
                        loadingOverlay.dismiss()
                        showBanner("Target ${desc.displayName} terdaftar di Target Registry!", EMERALD_OK, R.drawable.ic_check_circle)
                        refreshLibrary(deepPkg = desc.packageName)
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
                        val targetLabel = displayNameForPkg(m.targetPackage)
                        showBanner("${m.name} v${m.version} ditambahkan untuk $targetLabel!", EMERALD_OK, R.drawable.ic_check_circle)
                        toast("Modul ${m.name} siap untuk $targetLabel")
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
                                    "Sidik Kunci Penerbit:\n${sig.publisherKeySha256}\n\n" +
                                    "Hanya setujui jika Anda memercayai sumber modul ini."
                            )
                            .setPositiveButton("Setujui & Impor") { _, _ ->
                                executor.execute {
                                    trustStore.pinPublisherFingerprint(sig.publisherKeySha256)
                                    registryStore.importAfmod(rawBytes, autoEnable = true, requireTrustedPublisher = true)
                                    historyStore.append(
                                        "IMPORT_AFMOD",
                                        m.targetPackage,
                                        "Menyetujui & menambahkan ${m.name} v${m.version}",
                                        listOf(m.moduleId),
                                        preview.archiveSha256
                                    )
                                    runOnUiThread {
                                        showBanner("${m.name} berhasil ditambahkan!", EMERALD_OK, R.drawable.ic_check_circle)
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
                    showBanner("Modul ditolak: ${e.message}", ROSE_DANGER, R.drawable.ic_info)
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
                    appendLine("Launcher: $packageName v$APP_VERSION (code $APP_VERSION_CODE) | SHA-256: $launcherApkSha")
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

    // ==================== COLOR & UI HELPERS ====================
    private fun statusSortRank(s: TargetStatus): Int = when (s) {
        TargetStatus.SUPPORTED -> 0
        TargetStatus.AUTHORIZATION_REQUIRED -> 1
        TargetStatus.UNSUPPORTED -> 2
        TargetStatus.INCOMPATIBLE -> 3
        TargetStatus.TECHNICALLY_BLOCKED -> 4
        TargetStatus.POLICY_DENIED -> 5
    }

    private fun colorsForTargetStatus(status: TargetStatus): Pair<Int, Int> = when (status) {
        TargetStatus.SUPPORTED -> EMERALD_OK to EMERALD_BG
        TargetStatus.UNSUPPORTED -> CYAN_INFO to SURFACE_ELEVATED
        TargetStatus.INCOMPATIBLE -> AMBER_WARN to AMBER_BG
        TargetStatus.AUTHORIZATION_REQUIRED -> AMBER_WARN to AMBER_BG
        TargetStatus.TECHNICALLY_BLOCKED -> ROSE_DANGER to ROSE_BG
        TargetStatus.POLICY_DENIED -> ROSE_DANGER to ROSE_BG
    }

    private fun colorsForMatchState(state: ModuleMatchState): Pair<Int, Int> = when (state) {
        ModuleMatchState.ACTIVE -> EMERALD_OK to EMERALD_BG
        ModuleMatchState.UPDATE_AVAILABLE -> AMBER_WARN to AMBER_BG
        ModuleMatchState.COMPATIBLE -> CYAN_INFO to SURFACE_ELEVATED
        ModuleMatchState.INCOMPATIBLE -> AMBER_WARN to AMBER_BG
        ModuleMatchState.BLOCKED -> ROSE_DANGER to ROSE_BG
    }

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
            if (activeTab == NavTab.SETTINGS && showRawConsoleLog && DeveloperModePrefs.isDeveloperModeEnabled(this)) {
                renderActiveTab()
            }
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
