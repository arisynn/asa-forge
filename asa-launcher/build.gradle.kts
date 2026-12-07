import java.util.zip.ZipFile

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val generatedAsaAssetsDir = layout.buildDirectory.dir("generated/asaAssets")

fun containsBytes(haystack: ByteArray, needle: ByteArray): Boolean {
    if (needle.isEmpty() || haystack.size < needle.size) return false
    outer@ for (i in 0..(haystack.size - needle.size)) {
        for (j in needle.indices) {
            if (haystack[i + j] != needle[j]) continue@outer
        }
        return true
    }
    return false
}

fun extractVerifiedDex(apkFile: File, expectedDescriptor: String): ByteArray {
    val needle = expectedDescriptor.toByteArray(Charsets.UTF_8)
    ZipFile(apkFile).use { zip ->
        val entries = zip.entries()
        while (entries.hasMoreElements()) {
            val e = entries.nextElement()
            if (e.name.matches(Regex("^classes\\d*\\.dex$"))) {
                val bytes = zip.getInputStream(e).use { it.readBytes() }
                if (containsBytes(bytes, needle)) return bytes
            }
        }
    }
    error("No DEX in ${apkFile.name} contained descriptor $expectedDescriptor")
}

/**
 * Decoupled runtime bundling: asa-launcher ONLY bundles the stable AsaBridge v1 runtime DEX.
 * Zero sample or game modules are compiled into asa-launcher — all modules are imported offline as .afmod!
 */
val bundleAsaBridgeRuntime by tasks.registering {
    dependsOn(":asa-bridge-runtime:assembleRelease", ":asa-bridge-native:assembleRelease")
    val bridgeApk = project(":asa-bridge-runtime").layout.buildDirectory.file("outputs/apk/release/asa-bridge-runtime-release-unsigned.apk")
    val bridgeNativeAar = project(":asa-bridge-native").layout.buildDirectory.file("outputs/aar/asa-bridge-native-release.aar")
    inputs.file(bridgeApk)
    inputs.file(bridgeNativeAar)
    outputs.dir(generatedAsaAssetsDir)

    doLast {
        val rootOut = generatedAsaAssetsDir.get().asFile.resolve("asaforge")
        rootOut.mkdirs()
        val bridgeDex = extractVerifiedDex(
            bridgeApk.get().asFile,
            "Lcom/asaforge/bridge/runtime/AsaBridgeComponentFactory;"
        )
        rootOut.resolve("asa-bridge-runtime.dex").writeBytes(bridgeDex)

        ZipFile(bridgeNativeAar.get().asFile).use { zip ->
            val soEntry = zip.getEntry("jni/arm64-v8a/libasa_bridge_native.so")
                ?: error("Missing jni/arm64-v8a/libasa_bridge_native.so in asa-bridge-native-release.aar")
            rootOut.resolve("libasa_bridge_native.so").writeBytes(zip.getInputStream(soEntry).use { it.readBytes() })
        }
    }
}

val officialKeystorePath = System.getenv("ASAFORGE_KEYSTORE_PATH")
val hasOfficialKeystore = !officialKeystorePath.isNullOrBlank() && file(officialKeystorePath).exists()

android {
    namespace = "com.asaforge.launcher"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.asaforge.launcher"
        minSdk = 28
        targetSdk = 36
        versionCode = 218
        versionName = "2.2.0"
    }

    signingConfigs {
        if (hasOfficialKeystore) {
            create("official") {
                storeFile = file(officialKeystorePath!!)
                storePassword = System.getenv("ASAFORGE_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ASAFORGE_KEY_ALIAS")
                keyPassword = System.getenv("ASAFORGE_KEY_PASSWORD")
                storeType = "PKCS12"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (hasOfficialKeystore) {
                signingConfig = signingConfigs.getByName("official")
            }
        }
    }

    sourceSets {
        getByName("main") {
            assets.srcDir(generatedAsaAssetsDir)
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        checkReleaseBuilds = false
        abortOnError = false
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF"
            )
        }
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

tasks.configureEach {
    if ((name.startsWith("merge") && name.endsWith("Assets")) || name.contains("Lint")) {
        dependsOn(bundleAsaBridgeRuntime)
    }
}

dependencies {
    implementation(project(":asa-core"))
    implementation(project(":asa-module"))
    implementation(project(":asa-guard"))
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.13")
}
