package com.asaforge.sandbox.basic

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

class SandboxBasicActivity : Activity() {
    companion object {
        private const val TAG = "AsaSandboxBasic"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val appFactory = applicationInfo.appComponentFactory ?: "(none)"
        val runtimeCfg = runCatching {
            assets.open("asaforge/runtime-config.json").bufferedReader().use { it.readText() }
        }.getOrNull()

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
                val error = c.getField("error").get(item) as String
                if (state == "ACTIVE") activeCount++ else failedCount++
                moduleRows += buildString {
                    appendLine("• $id v$ver  [$state]")
                    appendLine("  ContextReadyAtInit: $ctxReady")
                    appendLine("  Summary: $summary")
                    if (error.isNotEmpty()) appendLine("  Error: $error")
                }
            }
        }

        val status = when {
            bridgeInit && activeCount > 0 && failedCount == 0 && SandboxBasicComponentFactory.delegateInvoked ->
                "PATCHED_AND_VERIFIED ($activeCount ACTIVE)"
            runtimeCfg != null ->
                "PATCHED_PARTIAL (active=$activeCount, failed=$failedCount)"
            else ->
                "UNPATCHED (CLEAN BASELINE)"
        }

        val report = buildString {
            appendLine("=== Asa Forge Sandbox Basic (v1.0.0) ===")
            appendLine("Package: $packageName")
            appendLine("STATUS: $status")
            appendLine("AppComponentFactory: $appFactory")
            appendLine("DelegateInvoked: ${SandboxBasicComponentFactory.delegateInvoked}")
            appendLine("AsaBridgeInitialized: $bridgeInit")
            appendLine()
            appendLine("--- Loaded Modules (${moduleRows.size}) ---")
            if (moduleRows.isEmpty()) {
                appendLine("(none — original unpatched sandbox APK)")
            } else {
                moduleRows.forEach { append(it) }
            }
            appendLine()
            appendLine("--- assets/asaforge/runtime-config.json ---")
            appendLine(runtimeCfg ?: "(not present)")
        }

        Log.i(TAG, "SANDBOX_STATUS=$status active=$activeCount failed=$failedCount delegate=${SandboxBasicComponentFactory.delegateInvoked}")

        val bg = if (activeCount > 0 && failedCount == 0) Color.parseColor("#081C15") else Color.parseColor("#06050D")
        val accent = if (activeCount > 0 && failedCount == 0) Color.parseColor("#10B981") else Color.parseColor("#DDBCFC")

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 48, 40, 120)
            setBackgroundColor(bg)
        }
        val title = TextView(this).apply {
            text = "Asa Sandbox Basic — $status"
            textSize = 18f
            setTypeface(null, Typeface.BOLD)
            setTextColor(accent)
            setPadding(0, 0, 0, 20)
        }
        val body = TextView(this).apply {
            text = report
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#F5E9FF"))
        }
        container.addView(title)
        container.addView(body)

        val scroll = ScrollView(this).apply {
            setBackgroundColor(bg)
            fitsSystemWindows = true
            addView(container)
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
