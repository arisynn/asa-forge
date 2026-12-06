package com.asaforge.samples.hello;

import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

public class HelloNativeModule implements AsaModuleEntry {
    private volatile String summary = "not-initialized";

    private static native String nativeGetGreeting();

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        // Verify Application Context is attached and usable inside onModuleInit (Revision #1)
        String pkg = context.getApplication().getPackageName();
        boolean hasFilesDir = context.getApplication().getFilesDir() != null;
        boolean loaded = context.loadNativeLibrary("asa_hello");
        if (!loaded) {
            throw new UnsatisfiedLinkError("Failed to load libasa_hello.so");
        }
        String greeting = nativeGetGreeting();
        summary = greeting + " | host=" + pkg + " | filesDirReady=" + hasFilesDir;
        context.logInfo("Initialized cleanly: " + summary);
    }

    @Override
    public String getDiagnosticSummary() {
        return summary;
    }
}
