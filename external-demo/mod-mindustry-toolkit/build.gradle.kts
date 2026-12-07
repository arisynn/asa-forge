/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
plugins {
    id("com.android.application")
}

android {
    namespace = "org.karisyono.mod.mindustry_toolkit"
    compileSdk = 36

    defaultConfig {
        applicationId = "org.karisyono.mod.mindustry_toolkit"
        minSdk = 28
        targetSdk = 36
        versionCode = 100
        versionName = "1.0.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    compileOnly(project(":asa-bridge-sdk"))
}
