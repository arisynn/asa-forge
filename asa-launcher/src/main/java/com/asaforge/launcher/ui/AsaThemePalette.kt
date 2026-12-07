/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher.ui

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color

/**
 * Automatic Day/Night color palette resolved directly from Android system uiMode.
 */
data class AsaThemePalette(
    val isDark: Boolean,
    val bg: Int,
    val surfaceCard: Int,
    val surfaceElevated: Int,
    val surfaceActive: Int,
    val strokeSubtle: Int,
    val violetPrimary: Int,
    val violetPrimaryEnd: Int,
    val violetGlow: Int,
    val accentSoft: Int,
    val onPrimary: Int,
    val textPrimary: Int,
    val textSecondary: Int,
    val textMuted: Int,
    val emeraldFg: Int,
    val emeraldBg: Int,
    val amberFg: Int,
    val amberBg: Int,
    val roseFg: Int,
    val roseBg: Int,
    val infoFg: Int,
    val infoBg: Int,
    val neutralPillFg: Int,
    val neutralPillBg: Int,
    val scrim: Int,
    val consoleBg: Int,
    val splashGlowCenter: Int,
    val splashGlowMid: Int,
    val splashRingStroke: Int
) {
    companion object {
        val DARK = AsaThemePalette(
            isDark = true,
            bg = Color.parseColor("#06050D"),
            surfaceCard = Color.parseColor("#110E1D"),
            surfaceElevated = Color.parseColor("#1A152C"),
            surfaceActive = Color.parseColor("#231742"),
            strokeSubtle = Color.parseColor("#282042"),
            violetPrimary = Color.parseColor("#8D38FC"),
            violetPrimaryEnd = Color.parseColor("#7627E8"),
            violetGlow = Color.parseColor("#A855F7"),
            accentSoft = Color.parseColor("#DDBCFC"),
            onPrimary = Color.parseColor("#FFFFFF"),
            textPrimary = Color.parseColor("#F5E9FF"),
            textSecondary = Color.parseColor("#A296BC"),
            textMuted = Color.parseColor("#6F6589"),
            emeraldFg = Color.parseColor("#10B981"),
            emeraldBg = Color.parseColor("#142E25"),
            amberFg = Color.parseColor("#F59E0B"),
            amberBg = Color.parseColor("#2E2312"),
            roseFg = Color.parseColor("#F43F5E"),
            roseBg = Color.parseColor("#2F141D"),
            infoFg = Color.parseColor("#22D3EE"),
            infoBg = Color.parseColor("#142733"),
            neutralPillFg = Color.parseColor("#9488B0"),
            neutralPillBg = Color.parseColor("#1C1730"),
            scrim = Color.parseColor("#D406050D"),
            consoleBg = Color.parseColor("#090713"),
            splashGlowCenter = Color.parseColor("#388D38FC"),
            splashGlowMid = Color.parseColor("#12DDBCFC"),
            splashRingStroke = Color.parseColor("#66C084FC")
        )

        val LIGHT = AsaThemePalette(
            isDark = false,
            bg = Color.parseColor("#F6F5FA"),
            surfaceCard = Color.parseColor("#FFFFFF"),
            surfaceElevated = Color.parseColor("#F0EDF8"),
            surfaceActive = Color.parseColor("#EDE5FF"),
            strokeSubtle = Color.parseColor("#E3DDF0"),
            violetPrimary = Color.parseColor("#7C3AED"),
            violetPrimaryEnd = Color.parseColor("#6D28D9"),
            violetGlow = Color.parseColor("#7C3AED"),
            accentSoft = Color.parseColor("#6D28D9"),
            onPrimary = Color.parseColor("#FFFFFF"),
            textPrimary = Color.parseColor("#171226"),
            textSecondary = Color.parseColor("#534B6B"),
            textMuted = Color.parseColor("#7D7596"),
            emeraldFg = Color.parseColor("#059669"),
            emeraldBg = Color.parseColor("#E6F7F1"),
            amberFg = Color.parseColor("#B45309"),
            amberBg = Color.parseColor("#FEF3DC"),
            roseFg = Color.parseColor("#E11D48"),
            roseBg = Color.parseColor("#FCE8EE"),
            infoFg = Color.parseColor("#0284C7"),
            infoBg = Color.parseColor("#E6F4FC"),
            neutralPillFg = Color.parseColor("#645C7A"),
            neutralPillBg = Color.parseColor("#EFEBF7"),
            scrim = Color.parseColor("#B8141026"),
            consoleBg = Color.parseColor("#F2EFF8"),
            splashGlowCenter = Color.parseColor("#2A7C3AED"),
            splashGlowMid = Color.parseColor("#107C3AED"),
            splashRingStroke = Color.parseColor("#557C3AED")
        )

        fun resolve(context: Context): AsaThemePalette {
            val nightMask = context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
            return if (nightMask == Configuration.UI_MODE_NIGHT_YES) DARK else LIGHT
        }
    }
}
