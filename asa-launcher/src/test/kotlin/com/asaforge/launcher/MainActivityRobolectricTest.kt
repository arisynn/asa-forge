/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import com.asaforge.launcher.security.KeystorePassphraseVault
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows
import org.robolectric.annotation.Config
import javax.crypto.KeyGenerator

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MainActivityRobolectricTest {

    @Before
    fun setUpTestKey() {
        val kg = KeyGenerator.getInstance("AES")
        kg.init(256)
        KeystorePassphraseVault.testWrapKeyOverride = kg.generateKey()
    }

    @After
    fun tearDownTestKey() {
        KeystorePassphraseVault.testWrapKeyOverride = null
    }

    @Test
    fun launchesProductionLauncherHidesSandboxesByDefaultAndRendersFourProductionTabs() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        val activity = controller.get()
        Shadows.shadowOf(activity.mainLooper).idle()

        val root = activity.findViewById<ViewGroup>(android.R.id.content)
        assertNotNull(root)
        val initialText = collectAllText(root)
        assertTrue("Expected APPLICATION LIBRARY header in UI", initialText.contains("APPLICATION LIBRARY"))
        assertTrue("Expected Import APK button in Library UI", initialText.contains("Import APK"))
        assertTrue("Expected Library nav tab", initialText.contains("Library"))
        assertTrue("Expected Modules nav tab", initialText.contains("Modules"))
        assertTrue("Expected History nav tab", initialText.contains("History"))
        assertTrue("Expected Settings nav tab", initialText.contains("Settings"))
        assertTrue("Expected v2.0.0 version label", initialText.contains("v2.0.0"))
        assertFalse("Built-in sandboxes must be hidden by default when Developer Mode is OFF", initialText.contains("Asa Sandbox Basic"))

        // Navigate to Settings tab and verify Developer Mode + Dynamic Target Registry render cleanly
        val settingsView = findViewWithText(root, "Settings")
        assertNotNull("Expected clickable Settings nav item", settingsView)
        (settingsView!!.parent as View).performClick()
        Shadows.shadowOf(activity.mainLooper).idle()

        val settingsText = collectAllText(root)
        assertTrue("Expected DYNAMIC TARGET REGISTRY in Settings", settingsText.contains("DYNAMIC TARGET REGISTRY"))
        assertTrue("Expected Developer Mode toggle in Settings", settingsText.contains("Developer Mode"))
        assertFalse("Developer Console must stay hidden when Developer Mode is OFF", settingsText.contains("Tampilkan Developer Console"))

        controller.pause().stop().destroy()
    }

    private fun findViewWithText(view: View, exact: String): View? {
        if (view is TextView && view.text?.toString() == exact) return view
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                findViewWithText(view.getChildAt(i), exact)?.let { return it }
            }
        }
        return null
    }

    private fun collectAllText(view: View): String {
        val sb = StringBuilder()
        if (view is TextView) sb.append(view.text).append('\n')
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                sb.append(collectAllText(view.getChildAt(i)))
            }
        }
        return sb.toString()
    }
}
