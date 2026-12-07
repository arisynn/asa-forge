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

class TargetAuthorizationException(
    message: String,
    val status: TargetStatus = TargetStatus.AUTHORIZATION_REQUIRED,
    val policyDecision: PolicyDecision = PolicyDecision.DENY_AUTHORIZATION
) : SecurityException(message)

/**
 * Backward-compatible Policy Facade over the general-purpose Dynamic Target Registry
 * (TargetRegistryStore + TargetEligibilityEvaluator).
 *
 * Strictly zero hardcoded third-party package rules: every non-built-in application is
 * evaluated uniformly via TargetRegistryStore + TargetEligibilityEvaluator.
 * Strictly orthogonal to Publisher Trust: even a TRUSTED_BUILTIN Ed25519 key cannot bypass
 * target authorization, verified technical barriers, or prohibited modification scopes.
 */
object TargetAuthorizationPolicy {
    @Deprecated("Reference constant only; no hardcoded policy rules apply to this package.")
    const val WILD_DARKNESS_PACKAGE = "com.ctugames.km2"

    const val SANDBOX_BASIC_PACKAGE = "com.asaforge.sandbox.basic"
    const val SANDBOX_SPLIT_PACKAGE = "com.asaforge.sandbox.split"
    const val SANDBOX_LUA_PACKAGE = "com.asaforge.sandbox.lua"
    const val LEGACY_WILDRE_TARGET_PACKAGE = "com.wildre.patchtarget"

    private val defaultRegistry = TargetRegistryStore(storeDir = null, includeBuiltins = true)

    val BUILTIN_PROFILES: List<TargetProfile> =
        TargetRegistryStore.BUILTIN_DESCRIPTORS.map { descriptorToProfile(it) }

    private val profileByPackage: Map<String, TargetProfile> =
        BUILTIN_PROFILES.associateBy { it.packageName }

    fun descriptorToProfile(d: TargetDescriptor): TargetProfile {
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = d.packageName,
            descriptor = d
        )
        return TargetProfile(
            packageName = d.packageName,
            displayName = d.displayName,
            shortName = d.shortName,
            kindLabel = d.kindLabel,
            isMultiSplit = d.isMultiSplit,
            supportsLuaHost = d.supportsLuaHost,
            showInLauncherSwitcher = d.showInLauncherSwitcher,
            mode = if (eval.canPatch) PolicyMode.AUTHORIZED_SANDBOX else PolicyMode.READ_ONLY_INSPECT,
            description = d.description
        )
    }

    fun getLauncherAuthorizedProfiles(registry: TargetRegistryStore = defaultRegistry): List<TargetProfile> =
        registry.listSwitcherDescriptors()
            .map { descriptorToProfile(it) }
            .filter { it.mode == PolicyMode.AUTHORIZED_SANDBOX }

    fun resolveProfile(packageName: String, registry: TargetRegistryStore = defaultRegistry): TargetProfile {
        registry.findDescriptor(packageName)?.let { return descriptorToProfile(it) }
        return profileByPackage[packageName] ?: TargetProfile(
            packageName = packageName,
            displayName = packageName,
            shortName = packageName.substringAfterLast('.'),
            kindLabel = "Unregistered",
            mode = PolicyMode.READ_ONLY_INSPECT,
            description = "Unregistered target (inspectable; add TargetDescriptor to evaluate compatibility & authorization)."
        )
    }

    fun evaluateMode(packageName: String, registry: TargetRegistryStore = defaultRegistry): PolicyMode =
        resolveProfile(packageName, registry).mode

    fun isPatchAuthorized(packageName: String, registry: TargetRegistryStore = defaultRegistry): Boolean {
        val report = TargetEligibilityEvaluator.evaluate(
            packageName = packageName,
            descriptor = registry.findDescriptor(packageName)
        )
        return report.canPatch
    }

    fun assertPatchAuthorized(packageName: String, registry: TargetRegistryStore = defaultRegistry) {
        val report = TargetEligibilityEvaluator.evaluate(
            packageName = packageName,
            descriptor = registry.findDescriptor(packageName)
        )
        if (!report.canPatch) {
            throw TargetAuthorizationException(
                "Target '${packageName}' cannot be patched [status=${report.status.name}, policy=${report.policy.decision.name}]: ${report.primaryReason}",
                status = report.status,
                policyDecision = report.policy.decision
            )
        }
    }
}
