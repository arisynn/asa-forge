/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

/**
 * Deterministic 4-Axis Target Eligibility Evaluator.
 *
 * Strictly separates and computes all four orthogonal axes independently on EVERY evaluation:
 * 1. Protection Indications (STATIC_HEURISTIC / INDICATION) — advisory ONLY, NEVER blocks patching
 *    and NEVER claims runtime incompatibility.
 * 2. Technical Evidence (STATIC_STRUCTURAL_PROOF / RUNTIME_OBSERVED) — concrete structural checks
 *    and genuinely verified barriers with explicit evidence; tracks runtimeTested honestly.
 * 3. Authorization Status (AUTHORIZED / AUTHORIZATION_REQUIRED / UNREGISTERED) — independent of
 *    technical signals, commercial flag, or Play Store distribution.
 * 4. Policy Decision (ALLOW_PATCH / DENY_PROHIBITED_SCOPE / DENY_TECHNICAL_BARRIER /
 *    DENY_INCOMPATIBLE / DENY_AUTHORIZATION / DENY_UNREGISTERED) — enforces prohibited scopes as
 *    POLICY_DENIED (never falsely labeled TECHNICALLY_BLOCKED).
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
        compatibilityErrors: List<String> = emptyList(),
        runtimeTested: Boolean = false
    ): TargetEvaluationReport {
        val rawSignals = buildList {
            descriptor?.verifiedBarriers?.let { addAll(it) }
            addAll(detectedSignals)
        }

        // =========================================================================
        // AXIS 1: PROTECTION INDICATIONS (Advisory ONLY — never blocks)
        // Guardrail: Any STATIC_HEURISTIC signal or VERIFIED_BARRIER lacking concrete
        // evidence is strictly downgraded into protectionIndications.
        // =========================================================================
        val protectionIndications = mutableListOf<IntegritySignal>()
        val verifiedBarriers = mutableListOf<IntegritySignal>()

        for (sig in rawSignals) {
            val isVerifiedBarrier = sig.confidence == SignalConfidence.VERIFIED_BARRIER &&
                sig.stage != EvidenceStage.STATIC_HEURISTIC &&
                sig.evidence.isNotBlank()
            if (isVerifiedBarrier) {
                verifiedBarriers += sig
            } else {
                protectionIndications += if (sig.confidence != SignalConfidence.INDICATION || sig.stage != EvidenceStage.STATIC_HEURISTIC) {
                    sig.copy(
                        confidence = SignalConfidence.INDICATION,
                        stage = EvidenceStage.STATIC_HEURISTIC
                    )
                } else {
                    sig
                }
            }
        }

        val effectiveRuntimeTested = runtimeTested || verifiedBarriers.any { it.stage == EvidenceStage.RUNTIME_OBSERVED }

        // =========================================================================
        // AXIS 2: TECHNICAL EVIDENCE (Structural compatibility & verified barriers)
        // Never claims runtime incompatibility if runtime has not been tested.
        // =========================================================================
        val incompatReasons = mutableListOf<String>()
        incompatReasons += compatibilityErrors

        var hostContractUnsupportedReason: String? = null
        if (descriptor == null) {
            hostContractUnsupportedReason =
                "No TargetDescriptor registered for '$packageName'; structural host contract not declared (runtime not tested)."
        } else {
            if (descriptor.hostContract == HostContractType.NONE) {
                hostContractUnsupportedReason =
                    "Target '${descriptor.displayName}' declares hostContract=NONE (no compatible runtime host adapter)."
            } else if (requiresLuaHost && !descriptor.supportsLuaHost && descriptor.hostContract != HostContractType.LUA_HOST_ADAPTER) {
                hostContractUnsupportedReason =
                    "Selected modules require Lua 5.4 host contract, which is not supported by '${descriptor.displayName}' (${descriptor.hostContract.name})."
            }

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
        }

        // Validate scope syntax (non-prohibited unrecognized scopes are compatibility errors)
        val prohibitedHits = requestedModuleScopes.mapNotNull { raw ->
            ScopePolicy.matchProhibited(raw)?.let { raw to it }
        }
        val parsedAllowedScopes = linkedSetOf<ModificationScope>()
        for (raw in requestedModuleScopes) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) continue
            if (ScopePolicy.matchProhibited(trimmed) != null) continue
            val parsed = ScopePolicy.parseAllowedOrNull(trimmed)
            if (parsed == null) {
                incompatReasons += "Unrecognized modificationScope '$trimmed'. Allowed scopes: ${ModificationScope.values().joinToString { it.name }}."
            } else {
                parsedAllowedScopes += parsed
            }
        }

        val technicalStatus: TechnicalCompatibilityStatus
        val technicalSummary: String
        when {
            verifiedBarriers.isNotEmpty() -> {
                technicalStatus = TechnicalCompatibilityStatus.VERIFIED_BARRIER_PRESENT
                val b = verifiedBarriers.first()
                technicalSummary = "Verified technical barrier (${b.code}, stage=${b.stage.name}): ${b.summary} [${b.evidence}]"
            }
            incompatReasons.isNotEmpty() -> {
                technicalStatus = TechnicalCompatibilityStatus.STRUCTURALLY_INCOMPATIBLE
                technicalSummary = incompatReasons.first()
            }
            hostContractUnsupportedReason != null -> {
                technicalStatus = TechnicalCompatibilityStatus.HOST_CONTRACT_UNSUPPORTED
                technicalSummary = hostContractUnsupportedReason
            }
            else -> {
                technicalStatus = TechnicalCompatibilityStatus.STRUCTURALLY_COMPATIBLE
                technicalSummary = if (effectiveRuntimeTested) {
                    "Structurally compatible and runtime-checked."
                } else {
                    "Structurally compatible at pre-packaging stage (runtime not yet tested)."
                }
            }
        }
        val technicalAssessment = TechnicalAssessment(
            status = technicalStatus,
            runtimeTested = effectiveRuntimeTested,
            compatibilityErrors = incompatReasons.toList(),
            verifiedBarriers = verifiedBarriers.toList(),
            summary = technicalSummary
        )

        // =========================================================================
        // AXIS 3: AUTHORIZATION STATUS (100% independent of technical signals)
        // Commercial or Play Store distribution NEVER causes denial by itself.
        // =========================================================================
        val authorizationAssessment = when {
            descriptor == null -> AuthorizationAssessment(
                status = AuthorizationStatus.UNREGISTERED,
                basis = null,
                reference = "",
                summary = "No TargetDescriptor registered for '$packageName'. Register a Target Descriptor (.aftarget / .target.json) to declare authorization and compatibility."
            )
            descriptor.authorizationBasis == AuthorizationBasis.UNVERIFIED_THIRD_PARTY -> AuthorizationAssessment(
                status = AuthorizationStatus.AUTHORIZATION_REQUIRED,
                basis = descriptor.authorizationBasis,
                reference = descriptor.authorizationReference,
                summary = "Target '${descriptor.displayName}' requires an explicit authorization basis (SELF_OWNED_SANDBOX, OPEN_SOURCE_PERMISSIVE, or EXPLICIT_OWNER_AUTHORIZATION) before patching."
            )
            else -> {
                val disallowedByTarget = parsedAllowedScopes.filter { it !in descriptor.allowedScopes }
                if (disallowedByTarget.isNotEmpty()) {
                    AuthorizationAssessment(
                        status = AuthorizationStatus.AUTHORIZATION_REQUIRED,
                        basis = descriptor.authorizationBasis,
                        reference = descriptor.authorizationReference,
                        disallowedScopes = disallowedByTarget,
                        summary = "Target '${descriptor.displayName}' does not authorize scope(s) ${disallowedByTarget.map { it.name }} (authorized: ${descriptor.allowedScopes.map { it.name }})."
                    )
                } else {
                    AuthorizationAssessment(
                        status = AuthorizationStatus.AUTHORIZED,
                        basis = descriptor.authorizationBasis,
                        reference = descriptor.authorizationReference,
                        summary = "Authorized via ${descriptor.authorizationBasis.name}."
                    )
                }
            }
        }

        // =========================================================================
        // AXIS 4: POLICY DECISION (Unconditional prohibited scope guard + synthesis)
        // Prohibited scopes -> POLICY_DENIED (NEVER TECHNICALLY_BLOCKED!).
        // =========================================================================
        val finalDecision: PolicyDecision
        val finalStatus: TargetStatus
        val reasons: List<String>

        when {
            prohibitedHits.isNotEmpty() -> {
                finalDecision = PolicyDecision.DENY_PROHIBITED_SCOPE
                finalStatus = TargetStatus.POLICY_DENIED
                reasons = prohibitedHits.map { (raw, p) ->
                    "Policy refusal: prohibited scope '$raw' (${p.displayLabel}) is unconditionally disallowed by Asa Forge."
                }
            }
            verifiedBarriers.isNotEmpty() -> {
                finalDecision = PolicyDecision.DENY_TECHNICAL_BARRIER
                finalStatus = TargetStatus.TECHNICALLY_BLOCKED
                reasons = verifiedBarriers.map { b ->
                    "Verified barrier (${b.code}, stage=${b.stage.name}): ${b.summary} [${b.evidence}]"
                }
            }
            incompatReasons.isNotEmpty() -> {
                finalDecision = PolicyDecision.DENY_INCOMPATIBLE
                finalStatus = TargetStatus.INCOMPATIBLE
                reasons = incompatReasons.toList()
            }
            descriptor == null -> {
                finalDecision = PolicyDecision.DENY_UNREGISTERED
                finalStatus = TargetStatus.UNSUPPORTED
                reasons = listOf(authorizationAssessment.summary)
            }
            hostContractUnsupportedReason != null -> {
                finalDecision = PolicyDecision.DENY_UNREGISTERED
                finalStatus = TargetStatus.UNSUPPORTED
                reasons = listOf(hostContractUnsupportedReason)
            }
            authorizationAssessment.status != AuthorizationStatus.AUTHORIZED -> {
                finalDecision = PolicyDecision.DENY_AUTHORIZATION
                finalStatus = TargetStatus.AUTHORIZATION_REQUIRED
                reasons = listOf(authorizationAssessment.summary)
            }
            else -> {
                finalDecision = PolicyDecision.ALLOW_PATCH
                finalStatus = TargetStatus.SUPPORTED
                val runtimeNote = if (effectiveRuntimeTested) "" else " (pre-packaging check; runtime not yet tested)"
                reasons = listOf(
                    "Target '${descriptor.displayName}' is authorized (${descriptor.authorizationBasis.name}) and structurally compatible (${descriptor.hostContract.name})$runtimeNote."
                )
            }
        }

        val policyAssessment = PolicyAssessment(
            decision = finalDecision,
            prohibitedScopes = prohibitedHits.map { it.second }.distinct(),
            summary = reasons.first()
        )

        return TargetEvaluationReport(
            packageName = packageName,
            status = finalStatus,
            canInspect = true,
            canPatch = (finalDecision == PolicyDecision.ALLOW_PATCH),
            primaryReason = reasons.first(),
            reasons = reasons,
            indications = protectionIndications.toList(),
            verifiedBarriers = verifiedBarriers.toList(),
            descriptor = descriptor,
            runtimeTested = effectiveRuntimeTested,
            protectionIndications = protectionIndications.toList(),
            technical = technicalAssessment,
            authorization = authorizationAssessment,
            policy = policyAssessment
        )
    }
}
