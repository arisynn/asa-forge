package com.asaforge.sandbox.basic

import android.app.AppComponentFactory
import android.app.Application
import android.util.Log

class SandboxBasicComponentFactory : AppComponentFactory() {
    companion object {
        @Volatile
        var delegateInvoked: Boolean = false
    }

    override fun instantiateApplication(cl: ClassLoader, className: String): Application {
        delegateInvoked = true
        Log.i("AsaSandboxBasic", "SandboxBasicComponentFactory.instantiateApplication invoked.")
        return super.instantiateApplication(cl, className)
    }
}
