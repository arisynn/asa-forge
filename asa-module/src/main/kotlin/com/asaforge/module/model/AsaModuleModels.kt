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

enum class ApkEntryOperation {
    ADD,
    REPLACE,
    REMOVE
}

/**
 * Targeted APK entry add/replace operation carried inside an .afmod package.
 * targetApk defaults to "base.apk" or targets a specific split APK (file name or splitName).
 */
data class ApkEntryMutation(
    val operation: ApkEntryOperation,
    val targetApk: String = DEFAULT_TARGET_APK,
    val destinationPath: String,
    val payloadBytes: ByteArray,
    val sha256: String = "",
    val storeUncompressed: Boolean? = null
) {
    companion object {
        const val DEFAULT_TARGET_APK = "base.apk"
    }
}

/**
 * Lightweight descriptor of an APK entry mutation (without raw payload bytes) for manifest & UI display.
 */
data class ApkEntryMutationSummary(
    val operation: ApkEntryOperation,
    val targetApk: String = ApkEntryMutation.DEFAULT_TARGET_APK,
    val destinationPath: String,
    val payloadPath: String = "",
    val size: Long = 0L,
    val sha256: String = "",
    val storeUncompressed: Boolean? = null
)

/**
 * Structured APK entry removal specification.
 * When targetApk is null, preserves legacy behavior (remove matching path in base and any split APK).
 */
data class ApkEntryRemoval(
    val targetApk: String? = null,
    val destinationPath: String
) {
    fun displayLabel(): String =
        if (targetApk.isNullOrBlank()) destinationPath else "$targetApk::$destinationPath"
}

data class AsaModulePayload(
    val moduleId: String,
    val name: String,
    val version: String,
    val versionCode: Int,
    val targetPackage: String,
    val minAsaApiVersion: Int = 1,
    val maxAsaApiVersion: Int? = null,
    val negotiatedApiVersion: Int = minAsaApiVersion,
    val compatibleVersionCodes: List<Long> = emptyList(),
    val supportedAbis: List<String> = listOf("arm64-v8a"),
    val entryClassName: String,
    val dexBytes: ByteArray,
    val nativeLibsArm64: Map<String, ByteArray> = emptyMap(),
    val defaultConfigJson: String? = null,
    val luaScripts: Map<String, ByteArray> = emptyMap(),
    val moduleAssets: Map<String, ByteArray> = emptyMap(),
    val addEntries: List<ApkEntryMutation> = emptyList(),
    val replaceEntries: List<ApkEntryMutation> = emptyList(),
    val removeEntries: List<String> = emptyList(),
    val removeEntrySpecs: List<ApkEntryRemoval> = emptyList(),
    val requestedCapabilities: List<String> = emptyList(),
    val modificationScopes: List<String> = emptyList(),
    val dependencies: List<ModuleDependency> = emptyList(),
    val publisherKeySha256: String = "",
    val publisherTrustLevel: String = "UNTRUSTED_UNPINNED"
) {
    fun effectiveRemovals(): List<ApkEntryRemoval> =
        if (removeEntrySpecs.isNotEmpty()) removeEntrySpecs
        else removeEntries.map { ApkEntryRemoval(targetApk = null, destinationPath = it) }
}
