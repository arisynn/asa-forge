pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "asa-forge"

// 4-Pillar Modular Platform
include(":asa-guard")
include(":asa-module")
include(":asa-core")
include(":asa-bridge-sdk")
include(":asa-bridge-native")
include(":asa-bridge-runtime")
include(":asa-launcher")

// Authorized Self-Owned Sandbox Targets
include(":targets:sandbox-basic")
include(":targets:sandbox-split")
include(":targets:sandbox-lua")

// Clean-Room Sample Modules (compiled independently against asa-bridge-sdk)
include(":sample-modules:mod-hello-native")
include(":sample-modules:mod-config-overlay")
include(":sample-modules:mod-zero-rebuild-proof")
include(":sample-modules:mod-split-probe")
include(":sample-modules:mod-lua-forge-kit")
include(":sample-modules:mod-lua-vitality")

// AC-16 & Real Open-Source Game Modules Outside Built-in Sandboxes (zero hardcode in launcher/core!)
include(":external-demo:offline-notes")
include(":external-demo:mod-notes-accessibility")
include(":external-demo:mod-spd-toolkit")
include(":external-demo:mod-mindustry-toolkit")
