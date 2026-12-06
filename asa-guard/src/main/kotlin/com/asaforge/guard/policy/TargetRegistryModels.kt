/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

/**
 * Five-state target eligibility taxonomy — replacing blanket "NO-GO".
 * Commercial, closed-source, or Play Store distribution alone NEVER determines TECHNICALLY_BLOCKED.
 */
enum class TargetStatus(val labelId: String) {
    SUPPORTED("Siap Didukung"),
    UNSUPPORTED("Belum Didukung"),
    INCOMPATIBLE("Tidak Kompatibel"),
    AUTHORIZATION_REQUIRED("Perlu Otorisasi"),
    TECHNICALLY_BLOCKED("Terblokir Teknis")
}

/**
 * Separates heuristic/advisory indications from verified unbypassable barriers to prevent false-positive NO-GO.
 * - INDICATION: informational observation ONLY (never triggers TECHNICALLY_BLOCKED by itself).
 * - VERIFIED_BARRIER: confirmed integrity/DRM/server-authoritative barrier Asa Forge refuses to bypass.
 */
enum class SignalConfidence {
    INDICATION,
    VERIFIED_BARRIER
}

data class IntegritySignal(
    val code: String,
    val confidence: SignalConfidence,
    val summary: String,
    val evidence: String = ""
)

enum class AuthorizationBasis {
    SELF_OWNED_SANDBOX,
    OPEN_SOURCE_PERMISSIVE,
    EXPLICIT_OWNER_AUTHORIZATION,
    UNVERIFIED_THIRD_PARTY
}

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
    val descriptor: TargetDescriptor? = null
)
