/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import com.asaforge.launcher.security.KeystorePassphraseVault
import com.asaforge.launcher.ui.AsaThemePalette
import org.junit.After
import org.junit.Assert.assertEquals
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
import java.time.Duration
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
    @Config(sdk = [34], qualifiers = "night")
    fun launchesProductionLauncherInDarkModeWithoutHypeCopyAndAutoDismissesBanner() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        val activity = controller.get()
        Shadows.shadowOf(activity.mainLooper).idle()

        assertTrue("Expected DARK palette under night qualifier", AsaThemePalette.resolve(activity).isDark)

        val root = activity.findViewById<ViewGroup>(android.R.id.content)
        assertNotNull(root)
        val initialText = collectAllText(root)
        assertTrue("Expected APPLICATION LIBRARY header in UI", initialText.contains("APPLICATION LIBRARY"))
        assertTrue("Expected Import APK button in Library UI", initialText.contains("Import APK"))
        assertTrue("Expected Library nav tab", initialText.contains("Library"))
        assertTrue("Expected Modules nav tab", initialText.contains("Modules"))
        assertTrue("Expected History nav tab", initialText.contains("History"))
        assertTrue("Expected Settings nav tab", initialText.contains("Settings"))
        assertTrue("Expected v2.0.1 version label", initialText.contains("v2.0.1"))
        assertFalse("Built-in sandboxes must be hidden by default when Developer Mode is OFF", initialText.contains("Asa Sandbox Basic"))

        // Verify status banner appears and auto-dismisses after its timer expires
        activity.showBanner("Aplikasi berhasil dipasang.", AsaThemePalette.DARK.emeraldFg, R.drawable.ic_check_circle)
        assertEquals(View.VISIBLE, activity.statusBannerBox.visibility)
        Shadows.shadowOf(activity.mainLooper).idleFor(Duration.ofMillis(MainActivity.BANNER_AUTO_DISMISS_MS))
        Shadows.shadowOf(activity.mainLooper).idleFor(Duration.ofMillis(350L))
        Shadows.shadowOf(activity.mainLooper).idle()
        assertEquals(View.GONE, activity.statusBannerBox.visibility)

        // Navigate to Settings tab and verify clean copy + Developer Mode + Dynamic Target Registry
        val settingsView = findViewWithText(root, "Settings")
        assertNotNull("Expected clickable Settings nav item", settingsView)
        (settingsView!!.parent as View).performClick()
        Shadows.shadowOf(activity.mainLooper).idle()

        val settingsText = collectAllText(root)
        assertTrue("Expected DYNAMIC TARGET REGISTRY in Settings", settingsText.contains("DYNAMIC TARGET REGISTRY"))
        assertTrue("Expected Developer Mode toggle in Settings", settingsText.contains("Developer Mode"))
        assertTrue("Expected automatic dark theme indicator", settingsText.contains("Otomatis (Gelap)"))
        assertFalse("Developer Console must stay hidden when Developer Mode is OFF", settingsText.contains("Tampilkan Developer Console"))
        assertFalse("Hype copy '100% Offline' must not appear in Settings", settingsText.contains("100% Offline"))
        assertFalse("Buzzword 'offline-first' must not appear in Settings", settingsText.contains("offline-first"))

        controller.pause().stop().destroy()
    }

    @Test
    @Config(sdk = [34], qualifiers = "notnight")
    fun launchesProductionLauncherAutomaticallyInLightMode() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        val activity = controller.get()
        Shadows.shadowOf(activity.mainLooper).idle()

        assertFalse("Expected LIGHT palette under notnight qualifier", AsaThemePalette.resolve(activity).isDark)

        val root = activity.findViewById<ViewGroup>(android.R.id.content)
        val settingsView = findViewWithText(root, "Settings")
        assertNotNull("Expected clickable Settings nav item", settingsView)
        (settingsView!!.parent as View).performClick()
        Shadows.shadowOf(activity.mainLooper).idle()

        val settingsText = collectAllText(root)
        assertTrue("Expected automatic light theme indicator", settingsText.contains("Otomatis (Terang)"))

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
