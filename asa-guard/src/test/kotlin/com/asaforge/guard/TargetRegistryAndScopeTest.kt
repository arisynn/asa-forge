/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard

import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.AuthorizationStatus
import com.asaforge.guard.policy.EvidenceStage
import com.asaforge.guard.policy.HostContractType
import com.asaforge.guard.policy.IntegritySignal
import com.asaforge.guard.policy.ModificationScope
import com.asaforge.guard.policy.PolicyDecision
import com.asaforge.guard.policy.ProhibitedScope
import com.asaforge.guard.policy.ScopePolicy
import com.asaforge.guard.policy.ScopePolicyViolationException
import com.asaforge.guard.policy.SignalConfidence
import com.asaforge.guard.policy.TargetDescriptor
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TargetStatus
import com.asaforge.guard.policy.TechnicalCompatibilityStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files

class TargetRegistryAndScopeTest {

    @Test
    fun differentiatesAllFiveTargetStatusesCleanly() {
        // 1. UNSUPPORTED (no descriptor)
        val unregistered = TargetEligibilityEvaluator.evaluate(
            packageName = "org.example.unregistered",
            targetVersionCode = 1L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = null
        )
        assertEquals(TargetStatus.UNSUPPORTED, unregistered.status)
        assertFalse(unregistered.canPatch)
        assertTrue(unregistered.canInspect)

        // 2. AUTHORIZATION_REQUIRED (commercial Play Store app with NO verified barrier -> NEVER false-positive TECHNICALLY_BLOCKED!)
        val commercialPlayStoreDesc = TargetDescriptor(
            packageName = "com.commercial.offlineapp",
            displayName = "Commercial Offline App",
            distributionChannel = "PLAY_STORE",
            commercial = true,
            hostContract = HostContractType.JVM_APP_COMPONENT_FACTORY,
            authorizationBasis = AuthorizationBasis.UNVERIFIED_THIRD_PARTY
        )
        val commercialUnauth = TargetEligibilityEvaluator.evaluate(
            packageName = commercialPlayStoreDesc.packageName,
            targetVersionCode = 10L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = commercialPlayStoreDesc,
            detectedSignals = listOf(
                IntegritySignal("NATIVE_LIBRARIES_PRESENT", SignalConfidence.INDICATION, "Has .so"),
                IntegritySignal("MULTI_SPLIT_PACKAGE", SignalConfidence.INDICATION, "Multi-split")
            )
        )
        assertEquals(TargetStatus.AUTHORIZATION_REQUIRED, commercialUnauth.status)
        assertFalse(commercialUnauth.canPatch)
        assertEquals(2, commercialUnauth.indications.size)
        assertTrue(commercialUnauth.verifiedBarriers.isEmpty())

        // 3. SUPPORTED (same commercial Play Store app once explicitly authorized -> SUPPORTED even with INDICATIONs!)
        val commercialAuthorized = commercialPlayStoreDesc.copy(
            authorizationBasis = AuthorizationBasis.EXPLICIT_OWNER_AUTHORIZATION,
            authorizationReference = "Signed partner modding license #42"
        )
        val supported = TargetEligibilityEvaluator.evaluate(
            packageName = commercialAuthorized.packageName,
            targetVersionCode = 10L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = commercialAuthorized,
            detectedSignals = listOf(
                IntegritySignal("NATIVE_LIBRARIES_PRESENT", SignalConfidence.INDICATION, "Advisory only")
            ),
            requestedModuleScopes = listOf("UI_CUSTOMIZATION", "ACCESSIBILITY")
        )
        assertEquals(TargetStatus.SUPPORTED, supported.status)
        assertTrue(supported.canPatch)

        // 4. INCOMPATIBLE (ABI or version mismatch)
        val incompatible = TargetEligibilityEvaluator.evaluate(
            packageName = commercialAuthorized.packageName,
            targetVersionCode = 10L,
            targetAbis = setOf("armeabi-v7a"),
            descriptor = commercialAuthorized
        )
        assertEquals(TargetStatus.INCOMPATIBLE, incompatible.status)
        assertFalse(incompatible.canPatch)

        // 5. TECHNICALLY_BLOCKED (ONLY when a VERIFIED_BARRIER with non-heuristic stage & concrete evidence is present)
        val blocked = TargetEligibilityEvaluator.evaluate(
            packageName = commercialAuthorized.packageName,
            targetVersionCode = 10L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = commercialAuthorized,
            detectedSignals = listOf(
                IntegritySignal(
                    code = "RUNTIME_INTEGRITY_CRASH",
                    confidence = SignalConfidence.VERIFIED_BARRIER,
                    summary = "Observed runtime crash during actual execution test",
                    evidence = "logcat: SIGABRT in CheckSignatureIntegrity",
                    stage = EvidenceStage.RUNTIME_OBSERVED
                )
            ),
            runtimeTested = true
        )
        assertEquals(TargetStatus.TECHNICALLY_BLOCKED, blocked.status)
        assertEquals(PolicyDecision.DENY_TECHNICAL_BARRIER, blocked.policy.decision)
        assertEquals(AuthorizationStatus.AUTHORIZED, blocked.authorization.status)
        assertEquals(TechnicalCompatibilityStatus.VERIFIED_BARRIER_PRESENT, blocked.technical.status)
        assertTrue(blocked.runtimeTested)
        assertFalse(blocked.canPatch)
        assertEquals(1, blocked.verifiedBarriers.size)

        // 6. Anti-false-positive guardrail: STATIC_HEURISTIC signal (even if mislabeled VERIFIED_BARRIER) MUST downgrade to indication!
        val heuristicOnly = TargetEligibilityEvaluator.evaluate(
            packageName = commercialAuthorized.packageName,
            targetVersionCode = 10L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = commercialAuthorized,
            detectedSignals = listOf(
                IntegritySignal(
                    code = "PROTECTION_WRAPPER_LIB_HINT",
                    confidence = SignalConfidence.VERIFIED_BARRIER,
                    summary = "Filename heuristic only",
                    evidence = "libpairipcore.so",
                    stage = EvidenceStage.STATIC_HEURISTIC
                )
            ),
            runtimeTested = false
        )
        assertEquals(TargetStatus.SUPPORTED, heuristicOnly.status)
        assertTrue(heuristicOnly.canPatch)
        assertFalse(heuristicOnly.runtimeTested)
        assertTrue(heuristicOnly.verifiedBarriers.isEmpty())
        assertEquals(1, heuristicOnly.protectionIndications.size)
        assertEquals(SignalConfidence.INDICATION, heuristicOnly.protectionIndications.first().confidence)
    }

    @Test
    fun unconditionallyBlocksAllProhibitedScopesAsPolicyDeniedNotTechnicalBarrier() {
        val selfOwned = TargetRegistryStore.BUILTIN_DESCRIPTORS.first()
        for (prohibited in ProhibitedScope.values()) {
            val report = TargetEligibilityEvaluator.evaluate(
                packageName = selfOwned.packageName,
                targetVersionCode = 1L,
                targetAbis = setOf("arm64-v8a"),
                descriptor = selfOwned,
                requestedModuleScopes = listOf(prohibited.name)
            )
            assertEquals("Must deny ${prohibited.name} as POLICY_DENIED", TargetStatus.POLICY_DENIED, report.status)
            assertEquals(PolicyDecision.DENY_PROHIBITED_SCOPE, report.policy.decision)
            assertEquals(AuthorizationStatus.AUTHORIZED, report.authorization.status)
            assertEquals(TechnicalCompatibilityStatus.STRUCTURALLY_COMPATIBLE, report.technical.status)
            assertFalse(report.runtimeTested)
            assertFalse(report.canPatch)

            try {
                ScopePolicy.validateDeclaredScopes(listOf(prohibited.name))
                fail("Expected ScopePolicyViolationException for ${prohibited.name}")
            } catch (_: ScopePolicyViolationException) {
                // expected
            }
        }
    }

    @Test
    fun modificationScopesNeverBypassAuthorizationOrVerifiedBarriers() {
        val unauthDesc = TargetDescriptor(
            packageName = "com.example.unauth",
            displayName = "Unauth App",
            authorizationBasis = AuthorizationBasis.UNVERIFIED_THIRD_PARTY
        )
        // Declaring benign ACCESSIBILITY scope MUST NOT grant patching when authorization is missing
        val rep = TargetEligibilityEvaluator.evaluate(
            packageName = unauthDesc.packageName,
            targetVersionCode = 1L,
            targetAbis = setOf("arm64-v8a"),
            descriptor = unauthDesc,
            requestedModuleScopes = listOf(ModificationScope.ACCESSIBILITY.name)
        )
        assertEquals(TargetStatus.AUTHORIZATION_REQUIRED, rep.status)
        assertFalse(rep.canPatch)
    }

    @Test
    fun dynamicTargetRegistryPersistsExternalDescriptorWithZeroHardcodingInCore() {
        val tmpDir = Files.createTempDirectory("asa_target_reg_test").toFile()
        try {
            val store1 = TargetRegistryStore(storeDir = tmpDir, includeBuiltins = true)
            assertNull(store1.findDescriptor("org.karisyono.offlinenotes"))

            val json = """
                {
                  "schemaVersion": 1,
                  "packageName": "org.karisyono.offlinenotes",
                  "displayName": "Offline Notes",
                  "hostContract": "JVM_APP_COMPONENT_FACTORY",
                  "authorization": {
                    "basis": "OPEN_SOURCE_PERMISSIVE",
                    "reference": "MPL-2.0"
                  },
                  "allowedScopes": ["UI_CUSTOMIZATION", "ACCESSIBILITY", "OFFLINE_QOL"]
                }
            """.trimIndent().toByteArray(StandardCharsets.UTF_8)

            val saved = store1.importDescriptorJson(json)
            assertEquals("org.karisyono.offlinenotes", saved.packageName)

            // Reload from disk in fresh instance
            val store2 = TargetRegistryStore(storeDir = tmpDir, includeBuiltins = true)
            val reloaded = store2.findDescriptor("org.karisyono.offlinenotes")
            assertNotNull(reloaded)
            assertEquals(AuthorizationBasis.OPEN_SOURCE_PERMISSIVE, reloaded!!.authorizationBasis)

            // Verify zero hardcoding of org.karisyono.offlinenotes inside platform modules
            val root = listOf(File(".."), File(".")).first { File(it, "asa-launcher").exists() }
            val platformDirs = listOf(
                File(root, "asa-guard/src/main"),
                File(root, "asa-module/src/main"),
                File(root, "asa-core/src/main"),
                File(root, "asa-bridge-runtime/src/main"),
                File(root, "asa-launcher/src/main")
            )
            for (dir in platformDirs) {
                dir.walkTopDown().filter { it.isFile }.forEach { f ->
                    val text = f.readText(StandardCharsets.UTF_8)
                    assertFalse(
                        "External AC-16 app package must NOT be hardcoded in ${f.path}",
                        text.contains("org.karisyono.offlinenotes")
                    )
                }
            }

            assertTrue(store2.removeUserDescriptor("org.karisyono.offlinenotes"))
            assertNull(store2.findDescriptor("org.karisyono.offlinenotes"))
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
