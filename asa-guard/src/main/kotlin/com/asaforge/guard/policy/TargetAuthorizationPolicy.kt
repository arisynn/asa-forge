/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

enum class PolicyMode {
    AUTHORIZED_SANDBOX,
    READ_ONLY_INSPECT
}

data class TargetProfile(
    val packageName: String,
    val displayName: String,
    val mode: PolicyMode,
    val description: String,
    val shortName: String = displayName,
    val kindLabel: String = "Single APK",
    val isMultiSplit: Boolean = false,
    val supportsLuaHost: Boolean = false,
    val showInLauncherSwitcher: Boolean = false
)

class TargetAuthorizationException(message: String) : SecurityException(message)

/**
 * Target Authorization Policy — Single Source of Truth, strictly ORTHOGONAL from Publisher Trust.
 * Fail-closed default: any package not registered as AUTHORIZED_SANDBOX is READ_ONLY_INSPECT.
 * Even a TRUSTED_BUILTIN module is blocked from patching third-party packages like com.ctugames.km2.
 */
object TargetAuthorizationPolicy {
    const val WILD_DARKNESS_PACKAGE = "com.ctugames.km2"
    const val SANDBOX_BASIC_PACKAGE = "com.asaforge.sandbox.basic"
    const val SANDBOX_SPLIT_PACKAGE = "com.asaforge.sandbox.split"
    const val SANDBOX_LUA_PACKAGE = "com.asaforge.sandbox.lua"
    const val LEGACY_WILDRE_TARGET_PACKAGE = "com.wildre.patchtarget"

    val BUILTIN_PROFILES: List<TargetProfile> = listOf(
        TargetProfile(
            packageName = SANDBOX_BASIC_PACKAGE,
            displayName = "Asa Sandbox Basic",
            shortName = "Sandbox Basic",
            kindLabel = "Single APK",
            isMultiSplit = false,
            supportsLuaHost = false,
            showInLauncherSwitcher = true,
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Self-owned single-APK Android 16 ARM64 multi-module sandbox target."
        ),
        TargetProfile(
            packageName = SANDBOX_SPLIT_PACKAGE,
            displayName = "Asa Sandbox Split",
            shortName = "Sandbox Split",
            kindLabel = "Multi-Split",
            isMultiSplit = true,
            supportsLuaHost = false,
            showInLauncherSwitcher = true,
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Self-owned bundletool multi-split Android 16 ARM64 sandbox target."
        ),
        TargetProfile(
            packageName = SANDBOX_LUA_PACKAGE,
            displayName = "Asa Sandbox Lua",
            shortName = "Sandbox Lua",
            kindLabel = "C++ / Lua 5.4",
            isMultiSplit = false,
            supportsLuaHost = true,
            showInLauncherSwitcher = true,
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Self-owned Android 16 ARM64 C++17 + Lua 5.4 + GLSurfaceView native runtime sandbox."
        ),
        TargetProfile(
            packageName = LEGACY_WILDRE_TARGET_PACKAGE,
            displayName = "Test Target App (Legacy v0.1)",
            shortName = "Legacy Target",
            kindLabel = "Legacy",
            isMultiSplit = false,
            supportsLuaHost = false,
            showInLauncherSwitcher = false,
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Legacy v0.1.1 self-owned sandbox target retained for backward compatibility."
        ),
        TargetProfile(
            packageName = WILD_DARKNESS_PACKAGE,
            displayName = "The Wild Darkness",
            shortName = "The Wild Darkness",
            kindLabel = "Read-Only",
            isMultiSplit = true,
            supportsLuaHost = false,
            showInLauncherSwitcher = false,
            mode = PolicyMode.READ_ONLY_INSPECT,
            description = "Integrity-protected third-party game. Permanently READ-ONLY inspection until authorized."
        )
    )

    private val profileByPackage: Map<String, TargetProfile> =
        BUILTIN_PROFILES.associateBy { it.packageName }

    fun getLauncherAuthorizedProfiles(): List<TargetProfile> =
        BUILTIN_PROFILES.filter { it.mode == PolicyMode.AUTHORIZED_SANDBOX && it.showInLauncherSwitcher }

    fun resolveProfile(packageName: String): TargetProfile {
        return profileByPackage[packageName] ?: TargetProfile(
            packageName = packageName,
            displayName = packageName,
            shortName = packageName.substringAfterLast('.'),
            kindLabel = "Read-Only",
            mode = PolicyMode.READ_ONLY_INSPECT,
            description = "Unregistered third-party package (fail-closed READ-ONLY)."
        )
    }

    fun evaluateMode(packageName: String): PolicyMode = resolveProfile(packageName).mode

    fun isPatchAuthorized(packageName: String): Boolean =
        evaluateMode(packageName) == PolicyMode.AUTHORIZED_SANDBOX

    fun assertPatchAuthorized(packageName: String) {
        if (!isPatchAuthorized(packageName)) {
            val extra = if (packageName == WILD_DARKNESS_PACKAGE) {
                " The Wild Darkness (com.ctugames.km2) is permanently restricted to READ-ONLY inspection regardless of module publisher trust."
            } else {
                " Package is not registered as an AUTHORIZED_SANDBOX profile (fail-closed)."
            }
            throw TargetAuthorizationException(
                "Target authorization denied for '$packageName'.$extra"
            )
        }
    }
}
