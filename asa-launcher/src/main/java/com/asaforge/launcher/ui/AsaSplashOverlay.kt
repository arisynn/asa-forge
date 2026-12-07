/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher.ui

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.AnimatedVectorDrawable
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.asaforge.launcher.R

/**
 * Minimalist flagship logo intro animation:
 * 1. Obsidian stage with subtle ambient glow & single thin concentric ring pulse.
 * 2. Real-time luminous contour stroke-trace of the authentic AF monogram -> smooth solid fill bloom.
 * 3. Center-expanding violet hairline, Expo-Out wordmark glide, and calm tagline fade.
 * 4. Silky fade-through transition into the app (respects reduced-motion & quiet tap-to-skip).
 */
object AsaSplashOverlay {

    fun attachAndPlay(context: Context, rootFrame: FrameLayout) {
        val animScale = runCatching {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f)
        }.getOrDefault(1f)
        if (animScale == 0f) return

        val density = context.resources.displayMetrics.density
        fun dp(v: Int) = (v * density).toInt()
        val expoOut = PathInterpolator(0.16f, 1f, 0.3f, 1f)
        val palette = AsaThemePalette.resolve(context)

        val overlay = FrameLayout(context).apply {
            setBackgroundColor(palette.bg)
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            isClickable = true
            isFocusable = true
        }

        // Whisper-soft violet ambient glow behind emblem
        val glowOrb = View(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                gradientType = GradientDrawable.RADIAL_GRADIENT
                gradientRadius = dp(150).toFloat()
                colors = intArrayOf(
                    palette.splashGlowCenter,
                    palette.splashGlowMid,
                    Color.TRANSPARENT
                )
            }
            layoutParams = FrameLayout.LayoutParams(dp(280), dp(280), Gravity.CENTER).apply {
                bottomMargin = dp(34)
            }
            scaleX = 0.72f
            scaleY = 0.72f
            alpha = 0f
        }
        overlay.addView(glowOrb)

        // Minimalist single concentric shock-ring expanding softly when fill blooms
        val pulseRing = View(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.TRANSPARENT)
                setStroke(dp(1), palette.splashRingStroke)
            }
            layoutParams = FrameLayout.LayoutParams(dp(180), dp(180), Gravity.CENTER).apply {
                bottomMargin = dp(34)
            }
            scaleX = 0.68f
            scaleY = 0.68f
            alpha = 0f
        }
        overlay.addView(pulseRing)

        val centerStack = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER
            )
        }

        val avdMark = ImageView(context).apply {
            setImageResource(R.drawable.avd_asa_forge_intro)
            layoutParams = LinearLayout.LayoutParams(dp(176), dp(114))
            scaleX = 0.92f
            scaleY = 0.92f
        }

        // Crisp 40dp center-expanding hairline divider
        val accentLine = View(context).apply {
            background = GradientDrawable().apply {
                setColor(palette.violetPrimary)
                cornerRadius = dp(2).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(dp(40), dp(2)).apply {
                topMargin = dp(20)
            }
            scaleX = 0f
            alpha = 0f
        }

        val wordmark = ImageView(context).apply {
            setImageResource(R.drawable.ic_asa_forge_wordmark)
            layoutParams = LinearLayout.LayoutParams(dp(196), dp(24)).apply {
                topMargin = dp(16)
            }
            alpha = 0f
            translationY = dp(10).toFloat()
        }

        val tagline = TextView(context).apply {
            text = "BEYOND THE ORIGINAL."
            textSize = 10f
            letterSpacing = 0.34f
            setTypeface(null, Typeface.NORMAL)
            setTextColor(palette.textSecondary)
            alpha = 0f
            translationY = dp(6).toFloat()
            setPadding(0, dp(10), 0, 0)
        }

        centerStack.addView(avdMark)
        centerStack.addView(accentLine)
        centerStack.addView(wordmark)
        centerStack.addView(tagline)
        overlay.addView(centerStack)
        rootFrame.addView(overlay)

        var dismissed = false
        fun dismissOverlay() {
            if (dismissed) return
            dismissed = true
            overlay.animate()
                .alpha(0f)
                .scaleX(1.02f)
                .scaleY(1.02f)
                .setDuration(300L)
                .setInterpolator(expoOut)
                .withEndAction { rootFrame.removeView(overlay) }
                .start()
        }

        overlay.setOnClickListener { dismissOverlay() }

        // 1. Stroke-trace -> fill-bloom AVD + gentle scale settle
        (avdMark.drawable as? AnimatedVectorDrawable)?.start()
        avdMark.animate()
            .scaleX(1f)
            .scaleY(1f)
            .setDuration(820L)
            .setInterpolator(expoOut)
            .start()

        // 2. Soft ambient glow & minimalist single ring bloom at fill moment (440ms)
        AnimatorSet().apply {
            playTogether(
                ObjectAnimator.ofFloat(glowOrb, View.ALPHA, 0f, 1f).setDuration(680L),
                ObjectAnimator.ofFloat(glowOrb, View.SCALE_X, 0.72f, 1.02f).setDuration(900L),
                ObjectAnimator.ofFloat(glowOrb, View.SCALE_Y, 0.72f, 1.02f).setDuration(900L)
            )
            startDelay = 260L
            interpolator = expoOut
            start()
        }

        AnimatorSet().apply {
            playTogether(
                ObjectAnimator.ofFloat(pulseRing, View.SCALE_X, 0.68f, 1.38f).setDuration(760L),
                ObjectAnimator.ofFloat(pulseRing, View.SCALE_Y, 0.68f, 1.38f).setDuration(760L),
                ObjectAnimator.ofFloat(pulseRing, View.ALPHA, 0f, 0.45f, 0f).setDuration(760L)
            )
            startDelay = 450L
            interpolator = expoOut
            start()
        }

        // 3. Hairline -> Wordmark -> Tagline clean staggered reveal
        accentLine.animate()
            .scaleX(1f)
            .alpha(0.9f)
            .setStartDelay(560L)
            .setDuration(420L)
            .setInterpolator(expoOut)
            .start()

        wordmark.animate()
            .alpha(1f)
            .translationY(0f)
            .setStartDelay(660L)
            .setDuration(480L)
            .setInterpolator(expoOut)
            .start()

        tagline.animate()
            .alpha(0.86f)
            .translationY(0f)
            .setStartDelay(820L)
            .setDuration(420L)
            .setInterpolator(expoOut)
            .start()

        // 4. Calm dissolve into UI
        overlay.postDelayed({ dismissOverlay() }, 1820L)
    }
}
