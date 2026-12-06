/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.asaforge.core.model.SplitSet
import com.asaforge.core.split.SplitApkManager
import java.io.File

object InstalledPackageHelper {
    fun findInstalledSplitSet(context: Context, packageName: String): SplitSet? {
        val appInfo = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.packageManager.getApplicationInfo(
                    packageName,
                    PackageManager.ApplicationInfoFlags.of(0L)
                )
            } else {
                @Suppress("DEPRECATION")
                context.packageManager.getApplicationInfo(packageName, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            return null
        }

        val files = mutableListOf<File>()
        appInfo.publicSourceDir?.let { files += File(it) }
            ?: appInfo.sourceDir?.let { files += File(it) }
        (appInfo.splitPublicSourceDirs ?: appInfo.splitSourceDirs)?.forEach { files += File(it) }
        if (files.isEmpty()) return null
        return SplitApkManager.resolveFromFiles(files.distinctBy { it.absolutePath })
    }
}
