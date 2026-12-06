/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package org.karisyono.offlinenotes

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.os.Build
import android.os.Bundle
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/**
 * Independent open-source Offline Notes app (ZERO dependency on Asa Forge; ordinary Android Activity).
 * Used for AC-16 to prove Dynamic Target Registry + .afmod integration outside built-in sandboxes
 * with zero hardcoded package references and zero launcher rebuild.
 */
class NotesActivity : Activity() {
    private val notes = mutableListOf(
        "Welcome to Offline Notes (Open-Source Standalone App)",
        "100% offline • Zero Asa Forge compile-time dependency"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#111318"))
            setPadding(40, 48, 40, 48)
        }

        val title = TextView(this).apply {
            text = "Offline Notes"
            textSize = 22f
            setTypeface(null, Typeface.BOLD)
            setTextColor(Color.parseColor("#F1F5F9"))
            tag = "notes_title"
        }
        val subtitle = TextView(this).apply {
            text = "org.karisyono.offlinenotes • v1.0.0 (External Open-Source App)"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, 6, 0, 24)
            tag = "notes_subtitle"
        }
        val input = EditText(this).apply {
            hint = "Write an offline note..."
            setHintTextColor(Color.parseColor("#64748B"))
            setTextColor(Color.parseColor("#F8FAFC"))
            setBackgroundColor(Color.parseColor("#1E293B"))
            setPadding(24, 20, 24, 20)
        }
        val listBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(0, 24, 0, 0)
            tag = "notes_list"
        }

        fun renderNotes() {
            listBox.removeAllViews()
            for (n in notes) {
                listBox.addView(TextView(this).apply {
                    text = "• $n"
                    textSize = 14f
                    setTextColor(Color.parseColor("#E2E8F0"))
                    setPadding(0, 10, 0, 10)
                    tag = "note_item"
                })
            }
        }

        val addBtn = Button(this).apply {
            text = "Add Note"
            setOnClickListener {
                val txt = input.text.toString().trim()
                if (txt.isNotEmpty()) {
                    notes.add(0, txt)
                    input.setText("")
                    renderNotes()
                }
            }
        }

        root.addView(title)
        root.addView(subtitle)
        root.addView(input)
        root.addView(addBtn)
        root.addView(listBox)
        renderNotes()

        val scroll = ScrollView(this).apply { addView(root) }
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
