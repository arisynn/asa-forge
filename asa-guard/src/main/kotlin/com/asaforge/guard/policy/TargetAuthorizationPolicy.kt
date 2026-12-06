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
    val description: String
)

class TargetAuthorizationException(message: String) : SecurityException(message)

/**
 * Target Authorization Policy — strictly ORTHOGONAL from Publisher Trust.
 * Fail-closed default: any package not registered as AUTHORIZED_SANDBOX is READ_ONLY_INSPECT.
 * Even a TRUSTED_BUILTIN module is blocked from patching third-party packages like com.ctugames.km2.
 */
object TargetAuthorizationPolicy {
    const val WILD_DARKNESS_PACKAGE = "com.ctugames.km2"
    const val SANDBOX_BASIC_PACKAGE = "com.asaforge.sandbox.basic"
    const val SANDBOX_SPLIT_PACKAGE = "com.asaforge.sandbox.split"
    const val LEGACY_WILDRE_TARGET_PACKAGE = "com.wildre.patchtarget"

    val BUILTIN_PROFILES: List<TargetProfile> = listOf(
        TargetProfile(
            packageName = SANDBOX_BASIC_PACKAGE,
            displayName = "Asa Forge Sandbox Basic",
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Self-owned single-APK Android 16 ARM64 multi-module sandbox target."
        ),
        TargetProfile(
            packageName = SANDBOX_SPLIT_PACKAGE,
            displayName = "Asa Forge Sandbox Split",
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Self-owned bundletool multi-split Android 16 ARM64 sandbox target."
        ),
        TargetProfile(
            packageName = LEGACY_WILDRE_TARGET_PACKAGE,
            displayName = "Test Target App (Legacy v0.1)",
            mode = PolicyMode.AUTHORIZED_SANDBOX,
            description = "Legacy v0.1.1 self-owned sandbox target retained during migration."
        ),
        TargetProfile(
            packageName = WILD_DARKNESS_PACKAGE,
            displayName = "The Wild Darkness",
            mode = PolicyMode.READ_ONLY_INSPECT,
            description = "Integrity-protected third-party game. Permanently READ-ONLY inspection until authorized."
        )
    )

    private val profileByPackage: Map<String, TargetProfile> =
        BUILTIN_PROFILES.associateBy { it.packageName }

    fun resolveProfile(packageName: String): TargetProfile {
        return profileByPackage[packageName] ?: TargetProfile(
            packageName = packageName,
            displayName = packageName,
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
