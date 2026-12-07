/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.content.Context

enum class LibraryFilter(val label: String) {
    ALL("All"),
    COMPATIBLE("Compatible"),
    GAMES("Games"),
    HAS_MODULES("Has Modules"),
    PATCHED("Patched"),
    IMPORTED("Imported")
}

enum class LibrarySort(val label: String) {
    COMPATIBLE_FIRST("Compatible First"),
    RECENTLY_PATCHED("Recently Patched"),
    NAME_AZ("A-Z")
}

/**
 * Local offline settings store for Production Launcher preferences & hidden-by-default Developer Mode.
 */
object DeveloperModePrefs {
    private const val PREFS_NAME = "asaforge_production_settings"
    private const val KEY_DEV_MODE = "developer_mode_enabled"
    private const val KEY_SORT = "library_sort"

    fun isDeveloperModeEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_DEV_MODE, false)

    fun setDeveloperModeEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_DEV_MODE, enabled)
            .apply()
    }

    fun getLibrarySort(context: Context): LibrarySort {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_SORT, LibrarySort.COMPATIBLE_FIRST.name)
        return runCatching { LibrarySort.valueOf(raw ?: LibrarySort.COMPATIBLE_FIRST.name) }
            .getOrDefault(LibrarySort.COMPATIBLE_FIRST)
    }

    fun setLibrarySort(context: Context, sort: LibrarySort) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_SORT, sort.name)
            .apply()
    }
}
