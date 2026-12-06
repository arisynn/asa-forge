/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

/**
 * Deterministic 5-state Target Eligibility Evaluator.
 *
 * Design guarantees:
 * 1. Never treats commercial, closed-source, or Play Store distribution as a blocker or NO-GO.
 * 2. Distinguishes SignalConfidence.INDICATION (advisory ONLY, never blocks) from SignalConfidence.VERIFIED_BARRIER
 *    (confirmed unbypassable barrier -> TECHNICALLY_BLOCKED) to eliminate false-positive NO-GO.
 * 3. Treats modificationScopes strictly as declarative policy metadata, NOT as a code security guarantee;
 *    target identity, authorization basis, signer trust, compatibility, and integrity are validated independently.
 * 4. Differentiates SUPPORTED, UNSUPPORTED, INCOMPATIBLE, AUTHORIZATION_REQUIRED, and TECHNICALLY_BLOCKED cleanly.
 */
object TargetEligibilityEvaluator {

    fun evaluate(
        packageName: String,
        targetVersionCode: Long? = null,
        targetAbis: Set<String> = emptySet(),
        descriptor: TargetDescriptor? = null,
        detectedSignals: List<IntegritySignal> = emptyList(),
        requestedModuleScopes: List<String> = emptyList(),
        requiresLuaHost: Boolean = false,
        compatibilityErrors: List<String> = emptyList()
    ): TargetEvaluationReport {
        val allSignals = buildList {
            descriptor?.verifiedBarriers?.let { addAll(it) }
            addAll(detectedSignals)
        }
        val indications = allSignals.filter { it.confidence == SignalConfidence.INDICATION }
        val verifiedBarriers = allSignals.filter { it.confidence == SignalConfidence.VERIFIED_BARRIER }

        // 1. Out-of-scope enforcement (unconditional, independent of target or publisher trust)
        val prohibitedHits = requestedModuleScopes.mapNotNull { raw ->
            ScopePolicy.matchProhibited(raw)?.let { raw to it }
        }
        if (prohibitedHits.isNotEmpty()) {
            val reasons = prohibitedHits.map { (raw, p) ->
                "Prohibited out-of-scope modification '$raw' (${p.displayLabel}) is unconditionally refused by Asa Forge."
            }
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.TECHNICALLY_BLOCKED,
                canInspect = true,
                canPatch = false,
                primaryReason = reasons.first(),
                reasons = reasons,
                indications = indications,
                verifiedBarriers = verifiedBarriers,
                descriptor = descriptor
            )
        }

        // 2. Verified unbypassable technical barriers ONLY (heuristic INDICATIONs NEVER trigger TECHNICALLY_BLOCKED!)
        if (verifiedBarriers.isNotEmpty()) {
            val reasons = verifiedBarriers.map { b ->
                val ev = if (b.evidence.isNotBlank()) " [${b.evidence}]" else ""
                "Verified barrier (${b.code}): ${b.summary}$ev"
            }
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.TECHNICALLY_BLOCKED,
                canInspect = true,
                canPatch = false,
                primaryReason = reasons.first(),
                reasons = reasons,
                indications = indications,
                verifiedBarriers = verifiedBarriers,
                descriptor = descriptor
            )
        }

        // 3. Target Registry & Host Contract availability -> UNSUPPORTED
        if (descriptor == null) {
            val msg = "No TargetDescriptor registered for '$packageName'. Register a Target Descriptor (.target.json) to define compatibility and authorization."
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.UNSUPPORTED,
                canInspect = true,
                canPatch = false,
                primaryReason = msg,
                reasons = listOf(msg),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = null
            )
        }
        if (descriptor.hostContract == HostContractType.NONE) {
            val msg = "Target '${descriptor.displayName}' declares hostContract=NONE (no compatible runtime host adapter yet)."
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.UNSUPPORTED,
                canInspect = true,
                canPatch = false,
                primaryReason = msg,
                reasons = listOf(msg),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }
        if (requiresLuaHost && !descriptor.supportsLuaHost && descriptor.hostContract != HostContractType.LUA_HOST_ADAPTER) {
            val msg = "Selected modules require Lua 5.4 host contract, which is not supported by '${descriptor.displayName}' (${descriptor.hostContract.name})."
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.UNSUPPORTED,
                canInspect = true,
                canPatch = false,
                primaryReason = msg,
                reasons = listOf(msg),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }

        // 4. Concrete technical compatibility checks -> INCOMPATIBLE
        val incompatReasons = mutableListOf<String>()
        incompatReasons += compatibilityErrors

        if (targetVersionCode != null) {
            val minVc = descriptor.minTargetVersionCode
            val maxVc = descriptor.maxTargetVersionCode
            if (minVc != null && targetVersionCode < minVc) {
                incompatReasons += "Target versionCode=$targetVersionCode is older than descriptor minimum ($minVc)."
            }
            if (maxVc != null && targetVersionCode > maxVc) {
                incompatReasons += "Target versionCode=$targetVersionCode exceeds descriptor maximum ($maxVc)."
            }
        }
        if (targetAbis.isNotEmpty() && descriptor.requiredAbis.isNotEmpty()) {
            val overlap = descriptor.requiredAbis.any { it in targetAbis }
            if (!overlap) {
                incompatReasons += "Target ABIs $targetAbis do not satisfy descriptor requiredAbis ${descriptor.requiredAbis}."
            }
        }
        if (incompatReasons.isNotEmpty()) {
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.INCOMPATIBLE,
                canInspect = true,
                canPatch = false,
                primaryReason = incompatReasons.first(),
                reasons = incompatReasons,
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }

        // 5. Authorization basis & allowed scope coverage -> AUTHORIZATION_REQUIRED
        // Note: commercial=true or distributionChannel="PLAY_STORE" NEVER blocks if authorizationBasis is valid!
        if (descriptor.authorizationBasis == AuthorizationBasis.UNVERIFIED_THIRD_PARTY) {
            val msg = "Target '${descriptor.displayName}' is technically inspectable with no verified barrier, " +
                "but requires an explicit authorization basis (SELF_OWNED_SANDBOX, OPEN_SOURCE_PERMISSIVE, or EXPLICIT_OWNER_AUTHORIZATION) before patching."
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.AUTHORIZATION_REQUIRED,
                canInspect = true,
                canPatch = false,
                primaryReason = msg,
                reasons = listOf(msg),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }

        val parsedScopes = try {
            ScopePolicy.validateDeclaredScopes(requestedModuleScopes)
        } catch (e: ScopePolicyViolationException) {
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.INCOMPATIBLE,
                canInspect = true,
                canPatch = false,
                primaryReason = e.message ?: "Invalid modification scope declaration.",
                reasons = listOf(e.message ?: "Invalid modification scope declaration."),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }

        val disallowedByTarget = parsedScopes.filter { it !in descriptor.allowedScopes }
        if (disallowedByTarget.isNotEmpty()) {
            val msg = "Target '${descriptor.displayName}' does not authorize scope(s) ${disallowedByTarget.map { it.name }} " +
                "(authorized scopes: ${descriptor.allowedScopes.map { it.name }})."
            return TargetEvaluationReport(
                packageName = packageName,
                status = TargetStatus.AUTHORIZATION_REQUIRED,
                canInspect = true,
                canPatch = false,
                primaryReason = msg,
                reasons = listOf(msg),
                indications = indications,
                verifiedBarriers = emptyList(),
                descriptor = descriptor
            )
        }

        // 6. All independent checks passed -> SUPPORTED
        val readyReason = buildString {
            append("Supported (${descriptor.authorizationBasis.name}, contract=${descriptor.hostContract.name})")
            if (indications.isNotEmpty()) {
                append(" with ${indications.size} advisory indication(s)")
            }
        }
        return TargetEvaluationReport(
            packageName = packageName,
            status = TargetStatus.SUPPORTED,
            canInspect = true,
            canPatch = true,
            primaryReason = readyReason,
            reasons = listOf(readyReason),
            indications = indications,
            verifiedBarriers = emptyList(),
            descriptor = descriptor
        )
    }
}
