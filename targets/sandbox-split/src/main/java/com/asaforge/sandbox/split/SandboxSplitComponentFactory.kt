package com.asaforge.sandbox.split

import android.app.AppComponentFactory
import android.app.Application
import android.util.Log

class SandboxSplitComponentFactory : AppComponentFactory() {
    companion object {
        @Volatile
        var delegateInvoked: Boolean = false
    }

    override fun instantiateApplication(cl: ClassLoader, className: String): Application {
        delegateInvoked = true
        Log.i("AsaSandboxSplit", "SandboxSplitComponentFactory.instantiateApplication invoked.")
        return super.instantiateApplication(cl, className)
    }
}
