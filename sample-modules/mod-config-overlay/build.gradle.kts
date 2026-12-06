plugins {
    id("com.android.application")
}

android {
    namespace = "com.asaforge.samples.overlay"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.asaforge.samples.overlay"
        minSdk = 28
        targetSdk = 36
        versionCode = 100
        versionName = "1.0.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        buildConfig = false
        resValues = false
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    compileOnly(project(":asa-bridge-sdk"))
}
