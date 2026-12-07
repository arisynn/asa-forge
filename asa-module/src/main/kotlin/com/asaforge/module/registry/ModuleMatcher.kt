/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.registry

import com.asaforge.guard.policy.IntegritySignal
import com.asaforge.guard.policy.PolicyDecision
import com.asaforge.guard.policy.TargetDescriptor
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetEvaluationReport
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.module.format.AfmodApiNegotiator
import com.asaforge.module.model.ApkEntryMutationSummary
import com.asaforge.module.model.ApkEntryOperation
import com.asaforge.module.model.ApkEntryRemoval
import com.asaforge.module.model.AsaModulePayload

/**
 * Dynamic per-module compatibility & lifecycle state for any target application.
 * Computed with zero hardcoded package names using AsaGuard's 4-axis TargetEligibilityEvaluator.
 */
enum class ModuleMatchState(val label: String) {
    ACTIVE("Active"),
    UPDATE_AVAILABLE("Update Available"),
    COMPATIBLE("Compatible"),
    INCOMPATIBLE("Incompatible"),
    BLOCKED("Blocked")
}

data class MatchedModuleEntry(
    val record: RegisteredModuleRecord,
    val state: ModuleMatchState,
    val reason: String,
    val deployedVersionCode: Int? = null,
    val evaluation: TargetEvaluationReport? = null,
    val minAsaApiVersion: Int = 1,
    val maxAsaApiVersion: Int? = null,
    val supportedAbis: List<String> = listOf("arm64-v8a"),
    val requestedCapabilities: List<String> = emptyList(),
    val modificationScopes: List<String> = emptyList(),
    val addEntries: List<ApkEntryMutationSummary> = emptyList(),
    val replaceEntries: List<ApkEntryMutationSummary> = emptyList(),
    val removeEntries: List<String> = emptyList(),
    val removeEntrySpecs: List<ApkEntryRemoval> = emptyList()
)

data class TargetModuleMatchSummary(
    val packageName: String,
    val matches: List<MatchedModuleEntry>
) {
    val activeCount: Int get() = matches.count { it.state == ModuleMatchState.ACTIVE }
    val updateAvailableCount: Int get() = matches.count { it.state == ModuleMatchState.UPDATE_AVAILABLE }
    val compatibleCount: Int get() = matches.count { it.state == ModuleMatchState.COMPATIBLE }
    val incompatibleCount: Int get() = matches.count { it.state == ModuleMatchState.INCOMPATIBLE }
    val blockedCount: Int get() = matches.count { it.state == ModuleMatchState.BLOCKED }
    val totalCount: Int get() = matches.size
}

/**
 * Dynamic AFMOD Matching Engine.
 *
 * Matches any installed or imported application against registered .afmod modules by:
 * 1. Exact targetPackage
 * 2. Target versionCode range (compatibleVersionCodes)
 * 3. Strict ABI compatibility (noarch/all ONLY for pure-DEX modules without native/Lua dependencies)
 * 4. AsaBridge API version bounds (AfmodApiNegotiator)
 * 5. Required capabilities (e.g. LUA_54 host requirement)
 * 6. Live publisher trust + AsaGuard 4-axis TargetEligibilityEvaluator (authorization, barriers, scopes)
 */
object ModuleMatcher {

    private val ARCH_INDEPENDENT_ABIS = setOf("noarch", "all")
    private val NATIVE_CAPABILITIES = setOf("LUA_54", "NATIVE_CABI", "NATIVE_BRIDGE")

    fun matchForTarget(
        packageName: String,
        targetVersionCode: Long?,
        targetAbis: Set<String>,
        deployedModuleVersions: Map<String, Int> = emptyMap(),
        descriptor: TargetDescriptor? = null,
        detectedSignals: List<IntegritySignal> = emptyList(),
        candidates: List<Pair<RegisteredModuleRecord, AsaModulePayload?>>,
        trustedFingerprints: Set<String> = emptySet(),
        runtimeTested: Boolean = false
    ): TargetModuleMatchSummary {
        val relevant = candidates.filter { (rec, _) -> rec.targetPackage == packageName }
        val normalizedTrusted = trustedFingerprints.map { it.uppercase() }.toSet()

        val results = relevant.map { (rec, payload) ->
            evaluateSingle(
                packageName = packageName,
                targetVersionCode = targetVersionCode,
                targetAbis = targetAbis,
                deployedVersionCode = deployedModuleVersions[rec.moduleId],
                descriptor = descriptor,
                detectedSignals = detectedSignals,
                record = rec,
                payload = payload,
                normalizedTrustedFingerprints = normalizedTrusted,
                runtimeTested = runtimeTested
            )
        }.sortedWith(
            compareBy<MatchedModuleEntry>(
                { stateSortOrder(it.state) },
                { it.record.name.lowercase() },
                { -it.record.versionCode }
            )
        )

        return TargetModuleMatchSummary(packageName = packageName, matches = results)
    }

    private fun stateSortOrder(state: ModuleMatchState): Int = when (state) {
        ModuleMatchState.ACTIVE -> 0
        ModuleMatchState.UPDATE_AVAILABLE -> 1
        ModuleMatchState.COMPATIBLE -> 2
        ModuleMatchState.INCOMPATIBLE -> 3
        ModuleMatchState.BLOCKED -> 4
    }

    private fun evaluateSingle(
        packageName: String,
        targetVersionCode: Long?,
        targetAbis: Set<String>,
        deployedVersionCode: Int?,
        descriptor: TargetDescriptor?,
        detectedSignals: List<IntegritySignal>,
        record: RegisteredModuleRecord,
        payload: AsaModulePayload?,
        normalizedTrustedFingerprints: Set<String>,
        runtimeTested: Boolean
    ): MatchedModuleEntry {
        // 1. Live publisher trust check (if trustedFingerprints supplied, enforce live trust)
        val fp = record.publisherKeySha256.uppercase()
        val trustLevelOk = record.trustLevel == PublisherTrustLevel.TRUSTED_BUILTIN ||
            record.trustLevel == PublisherTrustLevel.TRUSTED_USER_PINNED
        val trustLiveOk = if (normalizedTrustedFingerprints.isEmpty()) trustLevelOk else (fp in normalizedTrustedFingerprints && trustLevelOk)
        if (!trustLiveOk) {
            return MatchedModuleEntry(
                record = record,
                state = ModuleMatchState.BLOCKED,
                reason = "Publisher trust not verified (${record.trustLevel.name}).",
                deployedVersionCode = deployedVersionCode
            )
        }

        if (payload == null) {
            return MatchedModuleEntry(
                record = record,
                state = ModuleMatchState.BLOCKED,
                reason = "Module archive could not be verified from disk.",
                deployedVersionCode = deployedVersionCode
            )
        }

        val compatErrors = mutableListOf<String>()

        // 2. API version negotiation
        try {
            AfmodApiNegotiator.negotiate(payload.minAsaApiVersion, payload.maxAsaApiVersion)
        } catch (e: Exception) {
            compatErrors += (e.message ?: "Unsupported AsaBridge API version (${payload.minAsaApiVersion}..${payload.maxAsaApiVersion}).")
        }

        // 3. Target versionCode compatibility
        if (targetVersionCode != null && payload.compatibleVersionCodes.isNotEmpty() && targetVersionCode !in payload.compatibleVersionCodes) {
            compatErrors += "Target versionCode=$targetVersionCode not in module compatibleVersionCodes ${payload.compatibleVersionCodes}."
        }

        // 4. Strict ABI compatibility (same pure-DEX noarch/all invariant as PrePackagingValidator)
        val normalizedAbis = payload.supportedAbis.map { it.trim().lowercase() }.toSet()
        val hasNativeEntryMutation = (payload.addEntries + payload.replaceEntries).any {
            it.destinationPath.startsWith("lib/", ignoreCase = true) && it.destinationPath.endsWith(".so", ignoreCase = true)
        }
        val hasNativeDep = payload.nativeLibsArm64.isNotEmpty() ||
            hasNativeEntryMutation ||
            payload.luaScripts.isNotEmpty() ||
            payload.requestedCapabilities.any { it.uppercase() in NATIVE_CAPABILITIES }
        val isPureDexArchIndependent = !hasNativeDep && normalizedAbis.any { it in ARCH_INDEPENDENT_ABIS }
        if (!isPureDexArchIndependent) {
            if ("arm64-v8a" !in normalizedAbis) {
                compatErrors += "Module requires arm64-v8a ABI (declares ${payload.supportedAbis})."
            } else if (targetAbis.isNotEmpty() && normalizedAbis.none { it in targetAbis.map { h -> h.lowercase() } }) {
                compatErrors += "Module ABIs ${payload.supportedAbis} do not overlap target ABIs $targetAbis."
            }
        }

        // 5. AsaGuard 4-axis evaluation (independent scopes, authorization, barriers, capabilities)
        val requiresLua = payload.luaScripts.isNotEmpty() || "LUA_54" in payload.requestedCapabilities
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = packageName,
            targetVersionCode = targetVersionCode,
            targetAbis = targetAbis,
            descriptor = descriptor,
            detectedSignals = detectedSignals,
            requestedModuleScopes = payload.modificationScopes,
            requiresLuaHost = requiresLua,
            compatibilityErrors = compatErrors,
            runtimeTested = runtimeTested
        )

        val (state, reason) = when (eval.policy.decision) {
            PolicyDecision.DENY_PROHIBITED_SCOPE,
            PolicyDecision.DENY_TECHNICAL_BARRIER,
            PolicyDecision.DENY_AUTHORIZATION -> ModuleMatchState.BLOCKED to eval.primaryReason
            PolicyDecision.DENY_UNREGISTERED -> {
                // Distinguish missing Lua host capability (INCOMPATIBLE) vs unregistered target (BLOCKED)
                if (descriptor != null && requiresLua && !descriptor.supportsLuaHost) {
                    ModuleMatchState.INCOMPATIBLE to eval.primaryReason
                } else {
                    ModuleMatchState.BLOCKED to eval.primaryReason
                }
            }
            PolicyDecision.DENY_INCOMPATIBLE -> ModuleMatchState.INCOMPATIBLE to eval.primaryReason
            PolicyDecision.ALLOW_PATCH -> when {
                deployedVersionCode != null && deployedVersionCode == record.versionCode ->
                    ModuleMatchState.ACTIVE to "Active in target (v${record.version}, code ${record.versionCode})."
                deployedVersionCode != null && record.versionCode > deployedVersionCode ->
                    ModuleMatchState.UPDATE_AVAILABLE to "Newer version available (v${record.version} code ${record.versionCode} > deployed code $deployedVersionCode)."
                else ->
                    ModuleMatchState.COMPATIBLE to "Compatible and ready to apply (${eval.technical.summary})."
            }
        }

        return MatchedModuleEntry(
            record = record,
            state = state,
            reason = reason,
            deployedVersionCode = deployedVersionCode,
            evaluation = eval,
            minAsaApiVersion = payload.minAsaApiVersion,
            maxAsaApiVersion = payload.maxAsaApiVersion,
            supportedAbis = payload.supportedAbis,
            requestedCapabilities = payload.requestedCapabilities,
            modificationScopes = payload.modificationScopes,
            addEntries = payload.addEntries.map {
                ApkEntryMutationSummary(
                    operation = ApkEntryOperation.ADD,
                    targetApk = it.targetApk,
                    destinationPath = it.destinationPath,
                    size = it.payloadBytes.size.toLong(),
                    sha256 = it.sha256,
                    storeUncompressed = it.storeUncompressed
                )
            },
            replaceEntries = payload.replaceEntries.map {
                ApkEntryMutationSummary(
                    operation = ApkEntryOperation.REPLACE,
                    targetApk = it.targetApk,
                    destinationPath = it.destinationPath,
                    size = it.payloadBytes.size.toLong(),
                    sha256 = it.sha256,
                    storeUncompressed = it.storeUncompressed
                )
            },
            removeEntries = payload.removeEntries,
            removeEntrySpecs = payload.effectiveRemovals()
        )
    }
}
