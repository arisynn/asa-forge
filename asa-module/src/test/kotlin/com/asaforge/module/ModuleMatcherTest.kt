/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module

import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.HostContractType
import com.asaforge.guard.policy.TargetDescriptor
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.module.model.AsaModulePayload
import com.asaforge.module.registry.ModuleMatchState
import com.asaforge.module.registry.ModuleMatcher
import com.asaforge.module.registry.RegisteredModuleRecord
import org.junit.Assert.assertEquals
import org.junit.Test

class ModuleMatcherTest {

    private fun sampleRec(
        id: String,
        vc: Int = 100,
        pkg: String = "org.example.realapp",
        trust: PublisherTrustLevel = PublisherTrustLevel.TRUSTED_BUILTIN
    ) = RegisteredModuleRecord(
        moduleId = id,
        name = id,
        version = "1.$vc.0",
        versionCode = vc,
        author = "AsaForge",
        targetPackage = pkg,
        trustLevel = trust,
        publisherKeySha256 = "AA:BB:CC",
        archiveSha256 = "1234",
        blobRelativePath = "$id/$vc.afmod",
        enabled = true
    )

    private fun samplePayload(
        id: String,
        vc: Int = 100,
        pkg: String = "org.example.realapp",
        compatVcs: List<Long> = emptyList(),
        abis: List<String> = listOf("arm64-v8a"),
        minApi: Int = 1,
        caps: List<String> = emptyList(),
        scopes: List<String> = listOf("UI_CUSTOMIZATION")
    ) = AsaModulePayload(
        moduleId = id,
        name = id,
        version = "1.$vc.0",
        versionCode = vc,
        targetPackage = pkg,
        minAsaApiVersion = minApi,
        compatibleVersionCodes = compatVcs,
        supportedAbis = abis,
        entryClassName = "org.example.Mod",
        dexBytes = ByteArray(8),
        requestedCapabilities = caps,
        modificationScopes = scopes,
        publisherKeySha256 = "AA:BB:CC",
        publisherTrustLevel = PublisherTrustLevel.TRUSTED_BUILTIN.name
    )

    @Test
    fun classifiesActiveUpdateCompatibleIncompatibleAndBlockedAccurately() {
        val authorizedDesc = TargetDescriptor(
            packageName = "org.example.realapp",
            displayName = "Real App",
            hostContract = HostContractType.JVM_APP_COMPONENT_FACTORY,
            authorizationBasis = AuthorizationBasis.OPEN_SOURCE_PERMISSIVE,
            supportsLuaHost = false
        )

        val candidates = listOf(
            sampleRec("mod.active", 100) to samplePayload("mod.active", 100, abis = listOf("noarch")),
            sampleRec("mod.update", 110) to samplePayload("mod.update", 110),
            sampleRec("mod.compat", 100) to samplePayload("mod.compat", 100),
            sampleRec("mod.bad_ver", 100) to samplePayload("mod.bad_ver", 100, compatVcs = listOf(999L)),
            sampleRec("mod.bad_lua", 100) to samplePayload("mod.bad_lua", 100, caps = listOf("LUA_54")),
            sampleRec("mod.bad_abi", 100) to samplePayload("mod.bad_abi", 100, abis = listOf("armeabi-v7a")),
            sampleRec("mod.prohibited", 100) to samplePayload("mod.prohibited", 100, scopes = listOf("MONETIZATION_BILLING")),
            sampleRec("mod.other_app", 100, pkg = "org.other.app") to samplePayload("mod.other_app", 100, pkg = "org.other.app")
        )

        val summary = ModuleMatcher.matchForTarget(
            packageName = "org.example.realapp",
            targetVersionCode = 10L,
            targetAbis = setOf("arm64-v8a"),
            deployedModuleVersions = mapOf("mod.active" to 100, "mod.update" to 100),
            descriptor = authorizedDesc,
            candidates = candidates,
            trustedFingerprints = setOf("AA:BB:CC")
        )

        assertEquals(7, summary.totalCount)
        assertEquals(1, summary.activeCount)
        assertEquals(1, summary.updateAvailableCount)
        assertEquals(1, summary.compatibleCount)
        assertEquals(3, summary.incompatibleCount)
        assertEquals(1, summary.blockedCount)

        val byId = summary.matches.associateBy { it.record.moduleId }
        assertEquals(ModuleMatchState.ACTIVE, byId["mod.active"]!!.state)
        assertEquals(ModuleMatchState.UPDATE_AVAILABLE, byId["mod.update"]!!.state)
        assertEquals(ModuleMatchState.COMPATIBLE, byId["mod.compat"]!!.state)
        assertEquals(ModuleMatchState.INCOMPATIBLE, byId["mod.bad_ver"]!!.state)
        assertEquals(ModuleMatchState.INCOMPATIBLE, byId["mod.bad_lua"]!!.state)
        assertEquals(ModuleMatchState.INCOMPATIBLE, byId["mod.bad_abi"]!!.state)
        assertEquals(ModuleMatchState.BLOCKED, byId["mod.prohibited"]!!.state)
    }

    @Test
    fun blocksAllModulesWhenTargetLacksAuthorization() {
        val unauthDesc = TargetDescriptor(
            packageName = "com.thirdparty.game",
            displayName = "Third Party Game",
            hostContract = HostContractType.JVM_APP_COMPONENT_FACTORY,
            authorizationBasis = AuthorizationBasis.UNVERIFIED_THIRD_PARTY
        )
        val summary = ModuleMatcher.matchForTarget(
            packageName = "com.thirdparty.game",
            targetVersionCode = 1431L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = unauthDesc,
            candidates = listOf(sampleRec("mod.test", 100, pkg = "com.thirdparty.game") to samplePayload("mod.test", 100, pkg = "com.thirdparty.game")),
            trustedFingerprints = setOf("AA:BB:CC")
        )
        assertEquals(1, summary.blockedCount)
        assertEquals(ModuleMatchState.BLOCKED, summary.matches.first().state)
    }
}
