package com.asaforge.sandbox.split

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.view.WindowInsets
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class SandboxSplitActivity : Activity() {
    companion object {
        private const val TAG = "AsaSandboxSplit"
        init {
            System.loadLibrary("sandbox_split")
        }
    }

    private external fun nativeSplitHostBanner(): String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val splitDirs = applicationInfo.splitPublicSourceDirs ?: applicationInfo.splitSourceDirs ?: emptyArray()
        val hostNative = runCatching { nativeSplitHostBanner() }.getOrElse { "ERR: ${it.message}" }
        val appFactory = applicationInfo.appComponentFactory ?: "(none)"
        val localeTag = getString(R.string.split_locale_tag)

        val moduleRows = mutableListOf<String>()
        var activeCount = 0
        var failedCount = 0
        var bridgeInit = false

        runCatching {
            val coord = Class.forName("com.asaforge.bridge.runtime.AsaRuntimeCoordinator")
            bridgeInit = coord.getMethod("isInitialized").invoke(null) as Boolean
            val list = coord.getMethod("getTelemetrySnapshot").invoke(null) as List<*>
            for (item in list) {
                if (item == null) continue
                val c = item.javaClass
                val id = c.getField("moduleId").get(item) as String
                val ver = c.getField("version").get(item) as String
                val state = c.getField("state").get(item) as String
                val ctxReady = c.getField("contextReadyAtInit").getBoolean(item)
                val summary = c.getField("summary").get(item) as String
                if (state == "ACTIVE") activeCount++ else failedCount++
                moduleRows += "• $id v$ver [$state]\n  ContextReady=$ctxReady\n  $summary\n"
            }
        }

        val status = when {
            bridgeInit && activeCount > 0 && failedCount == 0 && SandboxSplitComponentFactory.delegateInvoked ->
                "MULTI_SPLIT_PATCHED_VERIFIED ($activeCount ACTIVE)"
            else ->
                "UNPATCHED MULTI-SPLIT BASELINE"
        }

        val report = buildString {
            appendLine("=== Asa Forge Sandbox Split (bundletool AAB) ===")
            appendLine("Package: $packageName")
            appendLine("STATUS: $status")
            appendLine("InstalledSplitApks: ${splitDirs.size} (+1 base = ${splitDirs.size + 1} total)")
            splitDirs.forEach { appendLine("  split: ${it.substringAfterLast('/')}") }
            appendLine("HostNativeSplit: $hostNative")
            appendLine("LocaleResource: $localeTag")
            appendLine("AppComponentFactory: $appFactory")
            appendLine("DelegateInvoked: ${SandboxSplitComponentFactory.delegateInvoked}")
            appendLine("AsaBridgeInitialized: $bridgeInit")
            appendLine()
            appendLine("--- Active .afmod Modules (${moduleRows.size}) ---")
            if (moduleRows.isEmpty()) appendLine("(none)") else moduleRows.forEach { append(it) }
        }

        Log.i(TAG, "SPLIT_STATUS=$status splits=${splitDirs.size} active=$activeCount")

        val bg = if (activeCount > 0 && failedCount == 0) Color.parseColor("#081C15") else Color.parseColor("#06050D")
        val accent = if (activeCount > 0 && failedCount == 0) Color.parseColor("#10B981") else Color.parseColor("#22D3EE")

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 100)
            setBackgroundColor(bg)
        }
        container.addView(TextView(this).apply {
            text = "Asa Sandbox Split — $status"
            textSize = 17f; setTypeface(null, Typeface.BOLD); setTextColor(accent)
            setPadding(0, 0, 0, 20)
        })
        container.addView(TextView(this).apply {
            text = report; textSize = 12f; typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#F5E9FF"))
        })
        val scroll = ScrollView(this).apply {
            setBackgroundColor(bg); fitsSystemWindows = true; addView(container)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            scroll.setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        setContentView(scroll)
    }
}
