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
    fun launchesMainActivityAndRendersAllCoreTabsAndTargetRegistryWithoutCrash() {
        val controller = Robolectric.buildActivity(MainActivity::class.java)
            .create()
            .start()
            .resume()
            .visible()
        val activity = controller.get()
        Shadows.shadowOf(activity.mainLooper).idle()

        val root = activity.findViewById<ViewGroup>(android.R.id.content)
        assertNotNull(root)
        val allText = collectAllText(root)
        assertTrue("Expected Target Switcher header in UI", allText.contains("PILIH APLIKASI TARGET"))
        assertTrue("Expected Dynamic Target Registry card in UI", allText.contains("TARGET REGISTRY"))
        assertTrue("Expected v2.0.0 version label", allText.contains("v2.0.0"))

        controller.pause().stop().destroy()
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
