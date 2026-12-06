/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

/**
 * Allowed local/offline modification scopes for Asa Forge as a general-purpose modular Android platform.
 *
 * IMPORTANT SECURITY NOTE:
 * Declaring a ModificationScope in a module manifest or TargetDescriptor is declarative policy metadata ONLY —
 * it is NEVER a code-level security guarantee. Target identity, authorization basis, Ed25519 publisher trust,
 * payload SHA-256 integrity, ABI/version compatibility, and host library collision safety are ALWAYS validated
 * independently.
 */
enum class ModificationScope(val displayLabel: String) {
    LOCAL_GAMEPLAY("Local Gameplay"),
    LOCAL_ITEMS_INVENTORY("Local Items & Inventory"),
    UI_CUSTOMIZATION("UI Customization"),
    PERFORMANCE_OPTIMIZATION("Performance Optimization"),
    ACCESSIBILITY("Accessibility"),
    OFFLINE_QOL("Offline Quality-of-Life")
}

/**
 * Strictly out-of-scope categories that Asa Forge unconditionally refuses to support or bypass.
 * No TargetDescriptor, user override, or trusted Ed25519 publisher key may authorize these scopes.
 */
enum class ProhibitedScope(val displayLabel: String) {
    MONETIZATION_BILLING("Monetization & Billing Manipulation"),
    PAID_CONTENT_BYPASS("Paid Content / Entitlement Bypass"),
    AUTH_SERVER_MANIPULATION("Authentication & Server Manipulation"),
    MULTIPLAYER_CHEAT("Multiplayer / Competitive Cheating"),
    DRM_INTEGRITY_BYPASS("DRM & Runtime Integrity Bypass")
}

class ScopePolicyViolationException(message: String) : SecurityException(message)

object ScopePolicy {
    private val prohibitedAliases: Map<String, ProhibitedScope> = mapOf(
        "MONETIZATION_BILLING" to ProhibitedScope.MONETIZATION_BILLING,
        "BILLING" to ProhibitedScope.MONETIZATION_BILLING,
        "IAP" to ProhibitedScope.MONETIZATION_BILLING,
        "IAP_BYPASS" to ProhibitedScope.MONETIZATION_BILLING,
        "PAID_CONTENT_BYPASS" to ProhibitedScope.PAID_CONTENT_BYPASS,
        "PAID_BYPASS" to ProhibitedScope.PAID_CONTENT_BYPASS,
        "ENTITLEMENT_BYPASS" to ProhibitedScope.PAID_CONTENT_BYPASS,
        "AUTH_SERVER_MANIPULATION" to ProhibitedScope.AUTH_SERVER_MANIPULATION,
        "AUTH_BYPASS" to ProhibitedScope.AUTH_SERVER_MANIPULATION,
        "SERVER_MANIPULATION" to ProhibitedScope.AUTH_SERVER_MANIPULATION,
        "MULTIPLAYER_CHEAT" to ProhibitedScope.MULTIPLAYER_CHEAT,
        "MULTIPLAYER" to ProhibitedScope.MULTIPLAYER_CHEAT,
        "PVP_CHEAT" to ProhibitedScope.MULTIPLAYER_CHEAT,
        "DRM_INTEGRITY_BYPASS" to ProhibitedScope.DRM_INTEGRITY_BYPASS,
        "DRM_BYPASS" to ProhibitedScope.DRM_INTEGRITY_BYPASS,
        "INTEGRITY_BYPASS" to ProhibitedScope.DRM_INTEGRITY_BYPASS,
        "ANTI_TAMPER_BYPASS" to ProhibitedScope.DRM_INTEGRITY_BYPASS
    )

    private val allowedByName: Map<String, ModificationScope> =
        ModificationScope.values().associateBy { it.name }

    fun matchProhibited(rawScope: String): ProhibitedScope? =
        prohibitedAliases[rawScope.trim().uppercase()]

    fun isProhibited(rawScope: String): Boolean = matchProhibited(rawScope) != null

    fun parseAllowedOrNull(rawScope: String): ModificationScope? =
        allowedByName[rawScope.trim().uppercase()]

    /**
     * Validates declared scope strings. Throws ScopePolicyViolationException if any scope is
     * hard-prohibited or unrecognized.
     */
    fun validateDeclaredScopes(rawScopes: List<String>): Set<ModificationScope> {
        val parsed = linkedSetOf<ModificationScope>()
        for (raw in rawScopes) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) continue
            val prohibited = matchProhibited(trimmed)
            if (prohibited != null) {
                throw ScopePolicyViolationException(
                    "Scope '$trimmed' maps to prohibited category ${prohibited.name} (${prohibited.displayLabel}). " +
                        "Asa Forge unconditionally refuses monetization, paid-bypass, auth/server, multiplayer-cheat, or DRM/integrity bypass scopes."
                )
            }
            val allowed = parseAllowedOrNull(trimmed)
                ?: throw ScopePolicyViolationException(
                    "Unrecognized modificationScope '$trimmed'. Allowed scopes: ${ModificationScope.values().joinToString { it.name }}."
                )
            parsed += allowed
        }
        return parsed
    }
}
