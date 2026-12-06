/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import com.asaforge.core.model.SplitSet

object InstallationManager {
    const val ACTION_INSTALL_RESULT = "com.asaforge.launcher.ACTION_INSTALL_RESULT"

    fun installSplitSet(context: Context, splitSet: SplitSet): Int {
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL).apply {
            setSize(splitSet.allApks.sumOf { it.length() })
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
            }
        }

        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            for (apk in splitSet.allApks) {
                session.openWrite(apk.name, 0L, apk.length()).use { out ->
                    apk.inputStream().use { it.copyTo(out, bufferSize = 64 * 1024) }
                    session.fsync(out)
                }
            }
            val callbackIntent = Intent(context, InstallResultReceiver::class.java).apply {
                action = ACTION_INSTALL_RESULT
            }
            val pendingIntent = PendingIntent.getBroadcast(
                context,
                sessionId,
                callbackIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )
            session.commit(pendingIntent.intentSender)
        }
        return sessionId
    }
}
