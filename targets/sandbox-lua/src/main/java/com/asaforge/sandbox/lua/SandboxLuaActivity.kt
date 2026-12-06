/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.sandbox.lua

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.opengl.GLSurfaceView
import android.os.Build
import android.os.Bundle
import android.os.Debug
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.WindowInsets
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import javax.microedition.khronos.egl.EGLConfig
import javax.microedition.khronos.opengles.GL10

class SandboxLuaActivity : Activity() {
    companion object {
        private const val TAG = "AsaSandboxLua"
        init {
            System.loadLibrary("sandbox_lua")
        }
    }

    private external fun nativeInitGlHost(worldSimLuaSource: String): Boolean
    private external fun nativeRenderFrame()
    private external fun nativeReadHudSnapshot(): String
    private external fun nativeDetachHost()

    private lateinit var glView: GLSurfaceView
    private lateinit var headerTv: TextView
    private lateinit var hudTv: TextView
    private val uiHandler = Handler(Looper.getMainLooper())
    private var hudPollingActive = false

    private val hudPoller = object : Runnable {
        override fun run() {
            if (!hudPollingActive) return
            refreshHud()
            uiHandler.postDelayed(this, 450L)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val worldSimSrc = assets.open("sim/world_sim.lua").bufferedReader().use { it.readText() }

        val root = FrameLayout(this)
        glView = GLSurfaceView(this).apply {
            setEGLContextClientVersion(2)
            preserveEGLContextOnPause = true
            setRenderer(object : GLSurfaceView.Renderer {
                override fun onSurfaceCreated(gl: GL10?, config: EGLConfig?) {
                    nativeInitGlHost(worldSimSrc)
                }
                override fun onSurfaceChanged(gl: GL10?, width: Int, height: Int) {
                    android.opengl.GLES20.glViewport(0, 0, width, height)
                }
                override fun onDrawFrame(gl: GL10?) {
                    nativeRenderFrame()
                }
            })
            renderMode = GLSurfaceView.RENDERMODE_CONTINUOUSLY
        }
        root.addView(glView)

        val hudContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(36, 44, 36, 120)
            setBackgroundColor(Color.parseColor("#8806050D"))
        }
        headerTv = TextView(this).apply {
            text = "Asa Sandbox Lua 5.4 — Initializing..."
            textSize = 16f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#DDBCFC"))
            setPadding(0, 0, 0, 14)
        }
        hudTv = TextView(this).apply {
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#F5E9FF"))
        }
        hudContainer.addView(headerTv)
        hudContainer.addView(hudTv)

        val scroll = ScrollView(this).apply { addView(hudContainer) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            scroll.setOnApplyWindowInsetsListener { v, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        root.addView(scroll)
        setContentView(root)
    }

    override fun onResume() {
        super.onResume()
        glView.onResume()
        hudPollingActive = true
        uiHandler.post(hudPoller)
    }

    override fun onPause() {
        hudPollingActive = false
        uiHandler.removeCallbacks(hudPoller)
        glView.onPause()
        super.onPause()
    }

    override fun onDestroy() {
        nativeDetachHost()
        super.onDestroy()
    }

    private fun refreshHud() {
        val moduleRows = mutableListOf<String>()
        var activeCount = 0
        var failedCount = 0
        var bridgeInit = false
        var delegateSource = "STANDALONE"

        runCatching {
            val coord = Class.forName("com.asaforge.bridge.runtime.AsaRuntimeCoordinator")
            bridgeInit = coord.getMethod("isInitialized").invoke(null) as Boolean
            delegateSource = coord.getMethod("getDelegateResolutionSource").invoke(null) as String
            val list = coord.getMethod("getTelemetrySnapshot").invoke(null) as List<*>
            for (item in list) {
                if (item == null) continue
                val c = item.javaClass
                val id = c.getField("moduleId").get(item) as String
                val ver = c.getField("version").get(item) as String
                val api = c.getField("negotiatedApiVersion").getInt(item)
                val state = c.getField("state").get(item) as String
                val summary = c.getField("summary").get(item) as String
                if (state == "ACTIVE") activeCount++ else failedCount++
                moduleRows += "• $id v$ver [api=v$api, $state]\n  $summary\n"
            }
        }

        val status = if (bridgeInit && activeCount > 0 && failedCount == 0 && SandboxLuaComponentFactory.delegateInvoked) {
            "LUA_SANDBOX_PATCHED_VERIFIED ($activeCount ACTIVE)"
        } else {
            "UNPATCHED LUA 5.4 BASELINE"
        }

        val pssMb = Debug.getPss() / 1024.0
        headerTv.text = "Asa Sandbox Lua — $status"
        headerTv.setTextColor(
            if (activeCount > 0 && failedCount == 0) Color.parseColor("#10B981") else Color.parseColor("#DDBCFC")
        )

        val simHud = nativeReadHudSnapshot()
        val full = buildString {
            appendLine("=== Asa Forge Native Lua 5.4 Sandbox (GLES 2.0) ===")
            appendLine("Package: $packageName | PSS: ${"%.1f".format(pssMb)} MB")
            appendLine("DelegateInvoked: ${SandboxLuaComponentFactory.delegateInvoked} | Source: $delegateSource")
            appendLine("AsaBridgeInitialized: $bridgeInit")
            appendLine()
            appendLine(simHud)
            appendLine()
            appendLine("--- Active .afmod Modules (${moduleRows.size}) ---")
            if (moduleRows.isEmpty()) appendLine("(none — tap AF pill after patching)") else moduleRows.forEach { append(it) }
        }
        hudTv.text = full
        Log.d(TAG, "STATUS=$status source=$delegateSource active=$activeCount")
    }
}
