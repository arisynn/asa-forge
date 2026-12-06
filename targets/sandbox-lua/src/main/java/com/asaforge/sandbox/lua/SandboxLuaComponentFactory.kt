/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.sandbox.lua

import android.app.Activity
import android.app.AppComponentFactory
import android.app.Application
import android.content.Intent

class SandboxLuaComponentFactory : AppComponentFactory() {
    companion object {
        @Volatile
        var delegateInvoked: Boolean = false
    }

    override fun instantiateApplication(cl: ClassLoader, className: String): Application {
        delegateInvoked = true
        return super.instantiateApplication(cl, className)
    }

    override fun instantiateActivity(cl: ClassLoader, className: String, intent: Intent?): Activity {
        delegateInvoked = true
        return super.instantiateActivity(cl, className, intent)
    }
}
