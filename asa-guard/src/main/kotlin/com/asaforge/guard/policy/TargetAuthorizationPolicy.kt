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
    val status: TargetStatus = TargetStatus.AUTHORIZATION_REQUIRED
) : SecurityException(message)

/**
 * Backward-compatible Policy Facade over the general-purpose Dynamic Target Registry
 * (TargetRegistryStore + TargetEligibilityEvaluator).
 *
 * Strictly orthogonal to Publisher Trust: even a TRUSTED_BUILTIN Ed25519 key cannot bypass
 * target authorization, verified integrity barriers, or prohibited modification scopes.
 */
object TargetAuthorizationPolicy {
    const val WILD_DARKNESS_PACKAGE = "com.ctugames.km2"
    const val SANDBOX_BASIC_PACKAGE = "com.asaforge.sandbox.basic"
    const val SANDBOX_SPLIT_PACKAGE = "com.asaforge.sandbox.split"
    const val SANDBOX_LUA_PACKAGE = "com.asaforge.sandbox.lua"
    const val LEGACY_WILDRE_TARGET_PACKAGE = "com.wildre.patchtarget"

    private val defaultRegistry = TargetRegistryStore(storeDir = null, includeBuiltins = true)

    val BUILTIN_PROFILES: List<TargetProfile> = buildList {
        for (d in TargetRegistryStore.BUILTIN_DESCRIPTORS) {
            add(descriptorToProfile(d))
        }
        add(
            TargetProfile(
                packageName = WILD_DARKNESS_PACKAGE,
                displayName = "The Wild Darkness",
                shortName = "The Wild Darkness",
                kindLabel = "Read-Only",
                isMultiSplit = true,
                supportsLuaHost = false,
                showInLauncherSwitcher = false,
                mode = PolicyMode.READ_ONLY_INSPECT,
                description = "Third-party title with verified runtime integrity barriers and no explicit host contract (read-only inspection)."
            )
        )
    }

    private val profileByPackage: Map<String, TargetProfile> =
        BUILTIN_PROFILES.associateBy { it.packageName }

    fun descriptorToProfile(d: TargetDescriptor): TargetProfile {
        val authorized = d.authorizationBasis != AuthorizationBasis.UNVERIFIED_THIRD_PARTY &&
            d.verifiedBarriers.none { it.confidence == SignalConfidence.VERIFIED_BARRIER } &&
            d.hostContract != HostContractType.NONE
        return TargetProfile(
            packageName = d.packageName,
            displayName = d.displayName,
            shortName = d.shortName,
            kindLabel = d.kindLabel,
            isMultiSplit = d.isMultiSplit,
            supportsLuaHost = d.supportsLuaHost,
            showInLauncherSwitcher = d.showInLauncherSwitcher,
            mode = if (authorized) PolicyMode.AUTHORIZED_SANDBOX else PolicyMode.READ_ONLY_INSPECT,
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
            val extra = if (packageName == WILD_DARKNESS_PACKAGE) {
                " Restricted to READ-ONLY inspection (verified integrity barrier / no explicit host contract / authorization required)."
            } else {
                ""
            }
            throw TargetAuthorizationException(
                "Target '${packageName}' cannot be patched [status=${report.status.name}]: ${report.primaryReason}$extra",
                status = report.status
            )
        }
    }
}
