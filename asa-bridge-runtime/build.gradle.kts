plugins {
    id("com.android.application")
}

android {
    namespace = "com.asaforge.bridge.runtime"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.asaforge.bridge.runtime"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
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
    implementation(project(":asa-bridge-sdk"))
    testImplementation("junit:junit:4.13.2")
}
