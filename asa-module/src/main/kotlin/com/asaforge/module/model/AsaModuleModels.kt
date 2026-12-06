/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.model

/**
 * Strict 5-state lifecycle distinguishing launcher configuration from live target runtime status.
 */
enum class ModuleLifecycleState {
    INSTALLED,        // Verified .afmod stored in registry, not selected for target
    SELECTED,         // Toggled ON in launcher for target
    PENDING_CHANGES,  // Launcher selection/version differs from currently installed target APK
    ACTIVE,           // Confirmed initialized inside target process by AsaBridge
    FAILED            // Failed JVM init, native load, or compatibility validation
}

data class ModuleDependency(
    val moduleId: String,
    val minVersionCode: Int = 1,
    val optional: Boolean = false
)

data class AsaModulePayload(
    val moduleId: String,
    val name: String,
    val version: String,
    val versionCode: Int,
    val targetPackage: String,
    val minAsaApiVersion: Int = 1,
    val entryClassName: String,
    val dexBytes: ByteArray,
    val nativeLibsArm64: Map<String, ByteArray> = emptyMap(),
    val defaultConfigJson: String? = null,
    val dependencies: List<ModuleDependency> = emptyList()
)
