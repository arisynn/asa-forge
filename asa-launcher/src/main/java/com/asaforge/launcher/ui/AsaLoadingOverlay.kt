/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher.ui

import android.animation.AnimatorSet
import android.animation.ObjectAnimator
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.AccelerateDecelerateInterpolator
import android.view.animation.LinearInterpolator
import android.view.animation.PathInterpolator
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.TextView
import com.asaforge.launcher.R

/**
 * Player-friendly animated AF logo loading modal shown during patching, verification, or install.
 * Hides raw technical logs behind smooth visual progress and clear human-readable stages.
 */
class AsaLoadingOverlay(
    private val context: Context,
    private val rootFrame: FrameLayout
) {
    private val density = context.resources.displayMetrics.density
    private fun dp(v: Int) = (v * density).toInt()

    private var scrimView: FrameLayout? = null
    private var titleView: TextView? = null
    private var subtitleView: TextView? = null
    private var progressFill: View? = null
    private var loopAnimators: AnimatorSet? = null

    fun show(title: String, subtitle: String, progressFraction: Float = 0.25f) {
        if (scrimView == null) {
            createAndAttach()
        }
        update(title, subtitle, progressFraction)
    }

    fun update(title: String, subtitle: String, progressFraction: Float) {
        titleView?.text = title
        subtitleView?.text = subtitle
        val clamped = progressFraction.coerceIn(0.08f, 1f)
        progressFill?.let { bar ->
            bar.post {
                val parentW = (bar.parent as? View)?.width ?: dp(220)
                val targetW = (parentW * clamped).toInt().coerceAtLeast(dp(18))
                val lp = bar.layoutParams
                lp.width = targetW
                bar.layoutParams = lp
            }
        }
    }

    fun dismiss() {
        val view = scrimView ?: return
        scrimView = null
        loopAnimators?.cancel()
        loopAnimators = null
        view.animate()
            .alpha(0f)
            .setDuration(200L)
            .withEndAction { rootFrame.removeView(view) }
            .start()
    }

    private fun createAndAttach() {
        val expoOut = PathInterpolator(0.16f, 1f, 0.3f, 1f)

        val scrim = FrameLayout(context).apply {
            setBackgroundColor(Color.parseColor("#D406050D"))
            layoutParams = FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT
            )
            isClickable = true
            isFocusable = true
            alpha = 0f
        }

        val card = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(28), dp(28), dp(28), dp(24))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#131022"))
                setStroke(dp(1), Color.parseColor("#352A58"))
                cornerRadius = dp(24).toFloat()
            }
            layoutParams = FrameLayout.LayoutParams(dp(292), ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER)
            scaleX = 0.94f
            scaleY = 0.94f
        }

        // Animated AF emblem framed by subtle rotating violet arc + breathing glow
        val emblemStage = FrameLayout(context).apply {
            layoutParams = LinearLayout.LayoutParams(dp(106), dp(106))
        }

        val softAura = View(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                gradientType = GradientDrawable.RADIAL_GRADIENT
                gradientRadius = dp(52).toFloat()
                colors = intArrayOf(Color.parseColor("#448D38FC"), Color.TRANSPARENT)
            }
            layoutParams = FrameLayout.LayoutParams(dp(104), dp(104), Gravity.CENTER)
        }

        val trackCircle = View(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.TRANSPARENT)
                setStroke(dp(2), Color.parseColor("#261E40"))
            }
            layoutParams = FrameLayout.LayoutParams(dp(88), dp(88), Gravity.CENTER)
        }

        val spinnerArc = ImageView(context).apply {
            setImageResource(R.drawable.ic_loader_arc)
            setColorFilter(Color.parseColor("#A855F7"))
            layoutParams = FrameLayout.LayoutParams(dp(96), dp(96), Gravity.CENTER)
        }

        val afMark = ImageView(context).apply {
            setImageResource(R.drawable.ic_asa_forge_mark)
            layoutParams = FrameLayout.LayoutParams(dp(54), dp(36), Gravity.CENTER)
        }

        emblemStage.addView(softAura)
        emblemStage.addView(trackCircle)
        emblemStage.addView(spinnerArc)
        emblemStage.addView(afMark)

        val titleTv = TextView(context).apply {
            textSize = 16.5f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#F5E9FF"))
            gravity = Gravity.CENTER
            setPadding(0, dp(16), 0, dp(6))
        }

        val subTv = TextView(context).apply {
            textSize = 12.5f
            setTextColor(Color.parseColor("#A99EC4"))
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, dp(18))
        }

        val barTrack = FrameLayout(context).apply {
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#231D38"))
                cornerRadius = dp(4).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(6)
            )
        }

        val barFill = View(context).apply {
            background = GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                intArrayOf(Color.parseColor("#8D38FC"), Color.parseColor("#DDBCFC"))
            ).apply {
                cornerRadius = dp(4).toFloat()
            }
            layoutParams = FrameLayout.LayoutParams(dp(40), ViewGroup.LayoutParams.MATCH_PARENT)
        }
        barTrack.addView(barFill)

        card.addView(emblemStage)
        card.addView(titleTv)
        card.addView(subTv)
        card.addView(barTrack)
        scrim.addView(card)
        rootFrame.addView(scrim)

        scrimView = scrim
        titleView = titleTv
        subtitleView = subTv
        progressFill = barFill

        scrim.animate().alpha(1f).setDuration(200L).setInterpolator(expoOut).start()
        card.animate().scaleX(1f).scaleY(1f).setDuration(240L).setInterpolator(expoOut).start()

        val rotateArc = ObjectAnimator.ofFloat(spinnerArc, View.ROTATION, 0f, 360f).apply {
            duration = 1250L
            repeatCount = ValueAnimator.INFINITE
            interpolator = LinearInterpolator()
        }
        val breatheX = ObjectAnimator.ofFloat(afMark, View.SCALE_X, 0.94f, 1.05f, 0.94f).apply {
            duration = 1500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
        }
        val breatheY = ObjectAnimator.ofFloat(afMark, View.SCALE_Y, 0.94f, 1.05f, 0.94f).apply {
            duration = 1500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
        }
        val auraPulse = ObjectAnimator.ofFloat(softAura, View.ALPHA, 0.45f, 1f, 0.45f).apply {
            duration = 1500L
            repeatCount = ValueAnimator.INFINITE
            interpolator = AccelerateDecelerateInterpolator()
        }

        loopAnimators = AnimatorSet().apply {
            playTogether(rotateArc, breatheX, breatheY, auraPulse)
            start()
        }
    }
}
