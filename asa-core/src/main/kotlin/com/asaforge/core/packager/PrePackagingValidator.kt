/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.guard.policy.PolicyDecision
import com.asaforge.guard.policy.ScopePolicyViolationException
import com.asaforge.guard.policy.TargetAuthorizationException
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.policy.TechnicalBarrierException
import com.asaforge.guard.security.Elf16KbValidator
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodApiNegotiator
import com.asaforge.module.format.AfmodRemoveEntryPolicy
import com.asaforge.module.model.AsaModulePayload

class HostNativeLibraryCollisionException(message: String) : IllegalStateException(message)
class PackagingCompatibilityException(message: String) : IllegalArgumentException(message)

/**
 * Unified pre-packaging security & compatibility validator shared by both AsaLauncher and AsaForgeCli.
 *
 * Independently enforces (never relying on declarative modificationScopes as a code security guarantee
 * and never claiming runtime incompatibility before runtime testing has occurred):
 * 1. Dynamic 4-axis Target Eligibility evaluation (Protection Indications, Technical Evidence,
 *    Authorization Status, Policy Decision).
 * 2. Exact targetPackage match per module.
 * 3. Target versionCode compatibility (when declared by module or TargetDescriptor).
 * 4. Strict ABI compatibility: noarch/all permitted ONLY for pure-DEX modules with zero native
 *    libraries and zero native/Lua runtime dependencies; native modules strictly enforce arm64-v8a
 *    and overlap with host split ABIs.
 * 5. Live Ed25519 publisher trust re-verification against current trusted fingerprints.
 * 6. Negotiated API version bounds.
 * 7. ARM64 16 KB ELF alignment for every module & bridge native library.
 * 8. Zero native library collisions against host base APK AND all split APKs (never silently overwrite).
 */
object PrePackagingValidator {

    private val defaultRegistry = TargetRegistryStore(storeDir = null, includeBuiltins = true)
    private val ARCH_INDEPENDENT_ABIS = setOf("noarch", "all")
    private val NATIVE_CAPABILITIES = setOf("LUA_54", "NATIVE_CABI", "NATIVE_BRIDGE")

    fun validate(
        baselineInspection: ApkInspectionReport,
        orderedModules: List<AsaModulePayload>,
        builtinTrustedFingerprints: Set<String> = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
        userPinnedFingerprints: Set<String> = emptySet(),
        enforcePublisherTrust: Boolean = true,
        extraBridgeNativeLibs: Map<String, ByteArray> = emptyMap(),
        targetRegistry: TargetRegistryStore = defaultRegistry
    ) {
        val targetPkg = baselineInspection.manifest.packageName
        val targetVersionCode = baselineInspection.manifest.versionCode
        val hostAbis = baselineInspection.allAbis

        // 1. 4-Axis Dynamic Target Evaluation (static pre-packaging: runtimeTested = false)
        val descriptor = targetRegistry.findDescriptor(targetPkg)
        val detectedSignals = IntegritySignalScanner.scan(baselineInspection)
        val allRequestedScopes = orderedModules.flatMap { it.modificationScopes }
        val requiresLuaHost = orderedModules.any { it.luaScripts.isNotEmpty() || "LUA_54" in it.requestedCapabilities }
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = targetPkg,
            targetVersionCode = targetVersionCode,
            targetAbis = hostAbis,
            descriptor = descriptor,
            detectedSignals = detectedSignals,
            requestedModuleScopes = allRequestedScopes,
            requiresLuaHost = requiresLuaHost,
            runtimeTested = false
        )
        if (!eval.canPatch) {
            when (eval.policy.decision) {
                PolicyDecision.DENY_PROHIBITED_SCOPE -> throw ScopePolicyViolationException(
                    "Policy refusal for '$targetPkg' [status=${eval.status.name}]: ${eval.primaryReason}"
                )
                PolicyDecision.DENY_TECHNICAL_BARRIER -> throw TechnicalBarrierException(
                    "Technical barrier for '$targetPkg' [status=${eval.status.name}, runtimeTested=${eval.runtimeTested}]: ${eval.primaryReason}",
                    runtimeTested = eval.runtimeTested
                )
                PolicyDecision.DENY_INCOMPATIBLE -> throw PackagingCompatibilityException(
                    "Target '$targetPkg' is structurally INCOMPATIBLE: ${eval.primaryReason}"
                )
                PolicyDecision.DENY_AUTHORIZATION,
                PolicyDecision.DENY_UNREGISTERED -> throw TargetAuthorizationException(
                    "Target '$targetPkg' cannot be patched [status=${eval.status.name}, policy=${eval.policy.decision.name}]: ${eval.primaryReason}",
                    status = eval.status,
                    policyDecision = eval.policy.decision
                )
                PolicyDecision.ALLOW_PATCH -> Unit
            }
        }

        // Collect ALL host native libraries across base APK and EVERY split APK
        val hostLibToApk = linkedMapOf<String, String>()
        for (split in baselineInspection.splits) {
            for (libPath in split.nativeLibs) {
                hostLibToApk[libPath] = split.fileName
            }
        }

        // Validate bridge native libraries (if injected) against host libs + 16 KB ELF
        for ((libName, elfBytes) in extraBridgeNativeLibs) {
            val elf = Elf16KbValidator.validate(elfBytes)
            if (!elf.validArm64 || !elf.aligned16Kb) {
                throw PackagingCompatibilityException(
                    "Bridge native library '$libName' failed Android 16 ARM64/16KB check: ${elf.error}"
                )
            }
            val fullPath = "lib/arm64-v8a/$libName"
            val hostOwner = hostLibToApk[fullPath]
            if (hostOwner != null) {
                throw HostNativeLibraryCollisionException(
                    "Bridge native library '$fullPath' collides with existing host library in '$hostOwner'."
                )
            }
        }

        val normalizedBuiltin = builtinTrustedFingerprints.map { it.uppercase() }.toSet()
        val normalizedPinned = userPinnedFingerprints.map { it.uppercase() }.toSet()

        for (mod in orderedModules) {
            // 2. Target package match
            if (mod.targetPackage != targetPkg) {
                throw PackagingCompatibilityException(
                    "Module '${mod.moduleId}' targets '${mod.targetPackage}', cannot package into '$targetPkg'."
                )
            }

            // 3. Compatible version codes
            if (mod.compatibleVersionCodes.isNotEmpty() && targetVersionCode !in mod.compatibleVersionCodes) {
                throw PackagingCompatibilityException(
                    "Module '${mod.moduleId}' is incompatible with $targetPkg versionCode=$targetVersionCode " +
                        "(supported: ${mod.compatibleVersionCodes})."
                )
            }

            // 4. ABI compatibility
            // noarch / all is ONLY allowed for strictly pure-DEX modules with zero native libraries
            // and zero native/Lua bridge dependencies.
            val normalizedAbis = mod.supportedAbis.map { it.trim().lowercase() }.toSet()
            val hasNativeDependency = mod.nativeLibsArm64.isNotEmpty() ||
                mod.luaScripts.isNotEmpty() ||
                mod.requestedCapabilities.any { it.uppercase() in NATIVE_CAPABILITIES } ||
                extraBridgeNativeLibs.isNotEmpty()
            val isPureDexArchIndependent = !hasNativeDependency && normalizedAbis.any { it in ARCH_INDEPENDENT_ABIS }

            if (!isPureDexArchIndependent) {
                if ("arm64-v8a" !in normalizedAbis) {
                    throw PackagingCompatibilityException(
                        "Module '${mod.moduleId}' does not support required Android 16 ABI 'arm64-v8a' " +
                            "(declares: ${mod.supportedAbis}, hasNativeDependency=$hasNativeDependency)."
                    )
                }
                if (hostAbis.isNotEmpty() && normalizedAbis.none { it in hostAbis.map { h -> h.lowercase() } }) {
                    throw PackagingCompatibilityException(
                        "Module '${mod.moduleId}' ABIs ${mod.supportedAbis} do not overlap target host ABIs $hostAbis."
                    )
                }
            }

            // 5. Live publisher trust re-verification (independent of modificationScopes!)
            if (enforcePublisherTrust) {
                val fp = mod.publisherKeySha256.uppercase()
                val liveTrusted = fp.isNotBlank() && (fp in normalizedBuiltin || fp in normalizedPinned)
                val levelOk = mod.publisherTrustLevel == PublisherTrustLevel.TRUSTED_BUILTIN.name ||
                    mod.publisherTrustLevel == PublisherTrustLevel.TRUSTED_USER_PINNED.name
                if (!liveTrusted || !levelOk) {
                    throw SecurityException(
                        "Publisher trust verification failed during packaging for module '${mod.moduleId}' " +
                            "(fingerprint='$fp', trustLevel='${mod.publisherTrustLevel}')."
                    )
                }
            }

            // 6. Negotiated API version validation & removeEntries safety policy
            AfmodApiNegotiator.negotiate(mod.minAsaApiVersion, mod.maxAsaApiVersion)
            AfmodRemoveEntryPolicy.validateAll(mod.removeEntries)

            // 7 & 8. Native library 16 KB ELF + host collision check (across base & ALL splits!)
            for ((libName, elfBytes) in mod.nativeLibsArm64) {
                val elf = Elf16KbValidator.validate(elfBytes)
                if (!elf.validArm64 || !elf.aligned16Kb) {
                    throw PackagingCompatibilityException(
                        "Native lib '$libName' in module '${mod.moduleId}' failed Android 16 ARM64/16KB check: ${elf.error}"
                    )
                }
                val fullPath = "lib/arm64-v8a/$libName"
                val hostOwner = hostLibToApk[fullPath]
                if (hostOwner != null) {
                    throw HostNativeLibraryCollisionException(
                        "Module '${mod.moduleId}' native library '$fullPath' collides with existing host library " +
                            "in '$hostOwner'. Silent overwrite of host libraries is forbidden."
                    )
                }
                if (libName in extraBridgeNativeLibs) {
                    throw HostNativeLibraryCollisionException(
                        "Module '${mod.moduleId}' native library '$libName' collides with AsaBridge native runtime library."
                    )
                }
            }
        }
    }
}
