/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

/**
 * Six-state target evaluation taxonomy — cleanly separating technical compatibility,
 * authorization, verified technical barriers, and policy refusals (replacing blanket "NO-GO").
 * Commercial, closed-source, or Play Store distribution alone NEVER determines TECHNICALLY_BLOCKED.
 */
enum class TargetStatus(val labelId: String) {
    SUPPORTED("Siap Didukung"),
    UNSUPPORTED("Belum Didukung"),
    INCOMPATIBLE("Tidak Kompatibel"),
    AUTHORIZATION_REQUIRED("Perlu Otorisasi"),
    TECHNICALLY_BLOCKED("Terblokir Teknis"),
    POLICY_DENIED("Ditolak Kebijakan")
}

/**
 * Separates advisory static protection indications from verified technical barriers.
 * - INDICATION: informational observation ONLY (never triggers TECHNICALLY_BLOCKED).
 * - VERIFIED_BARRIER: concrete structural impossibility or verified runtime failure evidence.
 */
enum class SignalConfidence {
    INDICATION,
    VERIFIED_BARRIER
}

/**
 * Identifies HOW an IntegritySignal was obtained so static filename/heuristic checks
 * can NEVER be confused with runtime verification results.
 */
enum class EvidenceStage {
    /** Static filename, archive layout, or heuristic observation (advisory ONLY — never blocks). */
    STATIC_HEURISTIC,
    /** Deterministic structural/format proof verified directly from APK bytes without running the app. */
    STATIC_STRUCTURAL_PROOF,
    /** Concrete runtime failure/barrier observed during an actual execution test. */
    RUNTIME_OBSERVED
}

data class IntegritySignal(
    val code: String,
    val confidence: SignalConfidence,
    val summary: String,
    val evidence: String = "",
    val stage: EvidenceStage = if (confidence == SignalConfidence.INDICATION) {
        EvidenceStage.STATIC_HEURISTIC
    } else {
        EvidenceStage.STATIC_STRUCTURAL_PROOF
    }
)

enum class AuthorizationBasis {
    SELF_OWNED_SANDBOX,
    OPEN_SOURCE_PERMISSIVE,
    EXPLICIT_OWNER_AUTHORIZATION,
    UNVERIFIED_THIRD_PARTY
}

enum class AuthorizationStatus {
    AUTHORIZED,
    AUTHORIZATION_REQUIRED,
    UNREGISTERED
}

data class AuthorizationAssessment(
    val status: AuthorizationStatus,
    val basis: AuthorizationBasis? = null,
    val reference: String = "",
    val disallowedScopes: List<ModificationScope> = emptyList(),
    val summary: String
)

enum class TechnicalCompatibilityStatus {
    STRUCTURALLY_COMPATIBLE,
    STRUCTURALLY_INCOMPATIBLE,
    HOST_CONTRACT_UNSUPPORTED,
    VERIFIED_BARRIER_PRESENT
}

data class TechnicalAssessment(
    val status: TechnicalCompatibilityStatus,
    val runtimeTested: Boolean = false,
    val compatibilityErrors: List<String> = emptyList(),
    val verifiedBarriers: List<IntegritySignal> = emptyList(),
    val summary: String
)

enum class PolicyDecision {
    ALLOW_PATCH,
    DENY_PROHIBITED_SCOPE,
    DENY_TECHNICAL_BARRIER,
    DENY_INCOMPATIBLE,
    DENY_AUTHORIZATION,
    DENY_UNREGISTERED
}

data class PolicyAssessment(
    val decision: PolicyDecision,
    val prohibitedScopes: List<ProhibitedScope> = emptyList(),
    val summary: String
)

class TechnicalBarrierException(
    message: String,
    val runtimeTested: Boolean = false
) : IllegalStateException(message)

enum class HostContractType {
    EXPLICIT_ASA_BRIDGE,
    JVM_APP_COMPONENT_FACTORY,
    LUA_HOST_ADAPTER,
    NONE
}

data class TargetDescriptor(
    val schemaVersion: Int = 1,
    val packageName: String,
    val displayName: String,
    val shortName: String = displayName,
    val kindLabel: String = "Target",
    val engineFamily: String = "ANDROID_JVM",
    val hostContract: HostContractType = HostContractType.JVM_APP_COMPONENT_FACTORY,
    val distributionChannel: String = "DIRECT_APK",
    val commercial: Boolean = false,
    val authorizationBasis: AuthorizationBasis = AuthorizationBasis.UNVERIFIED_THIRD_PARTY,
    val authorizationReference: String = "",
    val requiredAbis: List<String> = listOf("arm64-v8a"),
    val minTargetVersionCode: Long? = null,
    val maxTargetVersionCode: Long? = null,
    val isMultiSplit: Boolean = false,
    val supportsLuaHost: Boolean = false,
    val requiresNativeBridge: Boolean = false,
    val allowedScopes: Set<ModificationScope> = ModificationScope.values().toSet(),
    val verifiedBarriers: List<IntegritySignal> = emptyList(),
    val description: String = "",
    val builtIn: Boolean = false,
    val showInLauncherSwitcher: Boolean = true
)

data class TargetEvaluationReport(
    val packageName: String,
    val status: TargetStatus,
    val canInspect: Boolean = true,
    val canPatch: Boolean = (status == TargetStatus.SUPPORTED),
    val primaryReason: String,
    val reasons: List<String> = listOf(primaryReason),
    val indications: List<IntegritySignal> = emptyList(),
    val verifiedBarriers: List<IntegritySignal> = emptyList(),
    val descriptor: TargetDescriptor? = null,
    val runtimeTested: Boolean = false,
    val protectionIndications: List<IntegritySignal> = indications,
    val technical: TechnicalAssessment = TechnicalAssessment(
        status = if (verifiedBarriers.isNotEmpty()) {
            TechnicalCompatibilityStatus.VERIFIED_BARRIER_PRESENT
        } else {
            TechnicalCompatibilityStatus.STRUCTURALLY_COMPATIBLE
        },
        runtimeTested = runtimeTested,
        verifiedBarriers = verifiedBarriers,
        summary = primaryReason
    ),
    val authorization: AuthorizationAssessment = AuthorizationAssessment(
        status = when {
            descriptor == null -> AuthorizationStatus.UNREGISTERED
            descriptor.authorizationBasis == AuthorizationBasis.UNVERIFIED_THIRD_PARTY -> AuthorizationStatus.AUTHORIZATION_REQUIRED
            else -> AuthorizationStatus.AUTHORIZED
        },
        basis = descriptor?.authorizationBasis,
        reference = descriptor?.authorizationReference.orEmpty(),
        summary = primaryReason
    ),
    val policy: PolicyAssessment = PolicyAssessment(
        decision = when (status) {
            TargetStatus.SUPPORTED -> PolicyDecision.ALLOW_PATCH
            TargetStatus.POLICY_DENIED -> PolicyDecision.DENY_PROHIBITED_SCOPE
            TargetStatus.TECHNICALLY_BLOCKED -> PolicyDecision.DENY_TECHNICAL_BARRIER
            TargetStatus.INCOMPATIBLE -> PolicyDecision.DENY_INCOMPATIBLE
            TargetStatus.AUTHORIZATION_REQUIRED -> PolicyDecision.DENY_AUTHORIZATION
            TargetStatus.UNSUPPORTED -> PolicyDecision.DENY_UNREGISTERED
        },
        summary = primaryReason
    )
)
