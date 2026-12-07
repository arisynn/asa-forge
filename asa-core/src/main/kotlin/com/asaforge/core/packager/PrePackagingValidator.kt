/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.AxmlManifestParser
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.model.ApkEntrySummary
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
import com.asaforge.module.format.AfmodApkEntryPolicy
import com.asaforge.module.model.ApkEntryMutation
import com.asaforge.module.model.AsaModulePayload
import java.util.Locale
import java.util.zip.ZipFile

class HostNativeLibraryCollisionException(message: String) : IllegalStateException(message)
class PackagingCompatibilityException(message: String) : IllegalArgumentException(message)
class ApkEntryMutationException(message: String) : IllegalArgumentException(message)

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
        val availableSoFileNames = HashSet<String>()
        hostLibToApk.keys.forEach { availableSoFileNames += it.substringAfterLast('/') }
        extraBridgeNativeLibs.keys.forEach { availableSoFileNames += it }
        orderedModules.forEach { mod ->
            mod.nativeLibsArm64.keys.forEach { availableSoFileNames += it }
            (mod.addEntries + mod.replaceEntries)
                .filter { it.destinationPath.endsWith(".so", ignoreCase = true) }
                .forEach { availableSoFileNames += it.destinationPath.substringAfterLast('/') }
        }

        fun validateElfDtNeeded(label: String, elfBytes: ByteArray) {
            val needed = Elf16KbValidator.extractDtNeeded(elfBytes)
            for (dep in needed) {
                if (dep == "libc++_shared.so" && dep !in availableSoFileNames) {
                    throw PackagingCompatibilityException(
                        "Native library '$label' depends on unbundled '$dep' (DT_NEEDED); " +
                            "build with static STL (-DANDROID_STL=c++_static) or ensure target bundles '$dep'."
                    )
                }
            }
        }

        // Validate bridge native libraries (if injected) against host libs + 16 KB ELF + DT_NEEDED
        for ((libName, elfBytes) in extraBridgeNativeLibs) {
            val elf = Elf16KbValidator.validate(elfBytes)
            if (!elf.validArm64 || !elf.aligned16Kb) {
                throw PackagingCompatibilityException(
                    "Bridge native library '$libName' failed Android 16 ARM64/16KB check: ${elf.error}"
                )
            }
            validateElfDtNeeded("bridge:$libName", elfBytes)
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

        // Helper to resolve targetApk ("base.apk", split filename, or Android splitName) to baseline ApkEntrySummary
        val baseSummary = baselineInspection.splits.firstOrNull { it.isBase } ?: baselineInspection.splits.first()
        fun resolveTargetSplit(rawTargetApk: String): ApkEntrySummary {
            val clean = rawTargetApk.trim()
            if (clean.equals(ApkEntryMutation.DEFAULT_TARGET_APK, ignoreCase = true) ||
                clean.equals("base", ignoreCase = true)
            ) {
                return baseSummary
            }
            val byFileName = baselineInspection.splits.firstOrNull { it.fileName.equals(clean, ignoreCase = true) }
            if (byFileName != null) return byFileName
            val bySplitName = baselineInspection.splits.firstOrNull {
                !it.splitName.isNullOrBlank() && (
                    it.splitName.equals(clean, ignoreCase = true) ||
                        "split_${it.splitName}.apk".equals(clean, ignoreCase = true)
                    )
            }
            if (bySplitName != null) return bySplitName
            val available = baselineInspection.splits.joinToString(", ") {
                if (it.isBase) "${it.fileName} (base)"
                else "${it.fileName}${it.splitName?.let { s -> " [split=$s]" } ?: ""}"
            }
            throw ApkEntryMutationException(
                "Target APK '$rawTargetApk' not found in baseline split set (available: $available)."
            )
        }

        // Cache entry existence per baseline APK lazily only when modules declare addEntries or replaceEntries
        val apkEntrySets = HashMap<String, Set<String>>()
        fun entriesIn(split: ApkEntrySummary): Set<String> = apkEntrySets.getOrPut(split.fileName) {
            ZipFile(split.file).use { z ->
                val set = HashSet<String>()
                val en = z.entries()
                while (en.hasMoreElements()) {
                    val e = en.nextElement()
                    if (!e.isDirectory) set += e.name
                }
                set
            }
        }

        // Track resolved cross-module APK entry mutations: (canonicalApkFileName, destPath) -> (moduleId, op)
        val crossModuleClaims = HashMap<Pair<String, String>, Pair<String, String>>()
        val crossModuleGlobalRemovals = HashMap<String, String>()

        fun claimCrossModule(canonicalApk: String?, destPath: String, moduleId: String, opLabel: String) {
            if (canonicalApk == null) {
                val prevGlobal = crossModuleGlobalRemovals.put(destPath, moduleId)
                if (prevGlobal != null && prevGlobal != moduleId) {
                    throw ApkEntryMutationException(
                        "Cross-module collision on '$destPath': both '$prevGlobal' and '$moduleId' target this entry."
                    )
                }
                val existing = crossModuleClaims.entries.firstOrNull { (k, v) -> k.second == destPath && v.first != moduleId }
                if (existing != null) {
                    throw ApkEntryMutationException(
                        "Cross-module collision on '${existing.key.first}::$destPath': " +
                            "'${existing.value.first}' (${existing.value.second}) conflicts with '$moduleId' ($opLabel)."
                    )
                }
            } else {
                val globalOwner = crossModuleGlobalRemovals[destPath]
                if (globalOwner != null && globalOwner != moduleId) {
                    throw ApkEntryMutationException(
                        "Cross-module collision on '$canonicalApk::$destPath': " +
                            "'$globalOwner' (REMOVE) conflicts with '$moduleId' ($opLabel)."
                    )
                }
                val key = canonicalApk.lowercase(Locale.ROOT) to destPath
                val prev = crossModuleClaims.put(key, moduleId to opLabel)
                if (prev != null && prev.first != moduleId) {
                    throw ApkEntryMutationException(
                        "Cross-module collision on '$canonicalApk::$destPath': " +
                            "'${prev.first}' (${prev.second}) conflicts with '$moduleId' ($opLabel)."
                    )
                }
            }
        }

        for (libName in extraBridgeNativeLibs.keys) {
            claimCrossModule(baseSummary.fileName, "lib/arm64-v8a/$libName", "<asa-bridge>", "BRIDGE_NATIVE_LIB")
        }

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
            val hasNativeEntryMutation = (mod.addEntries + mod.replaceEntries).any {
                it.destinationPath.startsWith("lib/", ignoreCase = true) && it.destinationPath.endsWith(".so", ignoreCase = true)
            }
            val hasNativeDependency = mod.nativeLibsArm64.isNotEmpty() ||
                hasNativeEntryMutation ||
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

            // 6. Negotiated API version validation & add/replace/remove entry policy
            AfmodApiNegotiator.negotiate(mod.minAsaApiVersion, mod.maxAsaApiVersion)
            val effectiveRemovals = mod.effectiveRemovals()
            AfmodApkEntryPolicy.validateModuleMutations(
                addEntries = mod.addEntries,
                replaceEntries = mod.replaceEntries,
                removeSpecs = effectiveRemovals
            )

            // 6b. Validate target APK resolution, host preconditions, AndroidManifest package match, & cross-module collisions
            for (rem in effectiveRemovals) {
                val resolvedApk = rem.targetApk?.let { resolveTargetSplit(it).fileName }
                claimCrossModule(resolvedApk, rem.destinationPath, mod.moduleId, "REMOVE")
            }

            for (add in mod.addEntries) {
                val targetSplit = resolveTargetSplit(add.targetApk)
                claimCrossModule(targetSplit.fileName, add.destinationPath, mod.moduleId, "ADD")
                val existingEntries = entriesIn(targetSplit)
                if (add.destinationPath in existingEntries) {
                    throw ApkEntryMutationException(
                        "Module '${mod.moduleId}' cannot add '${add.destinationPath}' to '${targetSplit.fileName}': " +
                            "entry already exists in target APK (use replaceEntries instead)."
                    )
                }
                if (add.destinationPath.endsWith(".so", ignoreCase = true)) {
                    validateElfDtNeeded("${mod.moduleId}:${add.destinationPath}", add.payloadBytes)
                }
            }

            for (rep in mod.replaceEntries) {
                val targetSplit = resolveTargetSplit(rep.targetApk)
                claimCrossModule(targetSplit.fileName, rep.destinationPath, mod.moduleId, "REPLACE")
                val existingEntries = entriesIn(targetSplit)
                if (rep.destinationPath !in existingEntries) {
                    throw ApkEntryMutationException(
                        "Module '${mod.moduleId}' cannot replace '${rep.destinationPath}' in '${targetSplit.fileName}': " +
                            "entry does not exist in target APK (use addEntries instead)."
                    )
                }
                if (rep.destinationPath.endsWith(".so", ignoreCase = true)) {
                    validateElfDtNeeded("${mod.moduleId}:${rep.destinationPath}", rep.payloadBytes)
                }
                if (rep.destinationPath.equals("AndroidManifest.xml", ignoreCase = true)) {
                    val parsedManifest = try {
                        AxmlManifestParser.parse(rep.payloadBytes)
                    } catch (e: Exception) {
                        throw ApkEntryMutationException(
                            "Module '${mod.moduleId}' replacement AndroidManifest.xml failed AXML parsing: ${e.message}"
                        )
                    }
                    if (parsedManifest.packageName != targetPkg) {
                        throw ApkEntryMutationException(
                            "Module '${mod.moduleId}' replacement AndroidManifest.xml packageName '${parsedManifest.packageName}' " +
                                "does not match target '$targetPkg'."
                        )
                    }
                }
            }

            // 7 & 8. Native library 16 KB ELF + DT_NEEDED + host collision check (across base & ALL splits!)
            for ((libName, elfBytes) in mod.nativeLibsArm64) {
                val elf = Elf16KbValidator.validate(elfBytes)
                if (!elf.validArm64 || !elf.aligned16Kb) {
                    throw PackagingCompatibilityException(
                        "Native lib '$libName' in module '${mod.moduleId}' failed Android 16 ARM64/16KB check: ${elf.error}"
                    )
                }
                validateElfDtNeeded("${mod.moduleId}:$libName", elfBytes)
                val fullPath = "lib/arm64-v8a/$libName"
                claimCrossModule(baseSummary.fileName, fullPath, mod.moduleId, "NATIVE_LIB")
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

        // 9. Validate contiguous classes*.dex multidex numbering on base.apk after add/remove mutations
        val baseDexNames = baseSummary.dexEntries.toMutableSet()
        for (mod in orderedModules) {
            for (rem in mod.effectiveRemovals()) {
                val remTarget = rem.targetApk
                val appliesToBase = remTarget == null ||
                    resolveTargetSplit(remTarget).fileName == baseSummary.fileName
                if (appliesToBase) baseDexNames.remove(rem.destinationPath)
            }
            for (add in mod.addEntries) {
                if (resolveTargetSplit(add.targetApk).fileName == baseSummary.fileName &&
                    add.destinationPath.matches(Regex("^classes\\d*\\.dex$"))
                ) {
                    baseDexNames.add(add.destinationPath)
                }
            }
        }
        val dexIndices = baseDexNames.mapNotNull { name ->
            when {
                name == "classes.dex" -> 1
                else -> Regex("^classes(\\d+)\\.dex$").matchEntire(name)?.groupValues?.get(1)?.toIntOrNull()
            }
        }.sorted()
        if (dexIndices.isNotEmpty()) {
            for (expectedIdx in 1..dexIndices.last()) {
                if (expectedIdx !in dexIndices) {
                    val missingName = if (expectedIdx == 1) "classes.dex" else "classes$expectedIdx.dex"
                    throw ApkEntryMutationException(
                        "Non-contiguous multidex numbering in base.apk: '$missingName' is missing while " +
                            "higher DEX files exist ($baseDexNames). Android ART stops loading at the first DEX gap."
                    )
                }
            }
        }

        // 10. Detect duplicate class definitions across module DEXes and added classes*.dex payloads
        val seenDexClasses = HashMap<String, String>()
        fun inspectDexClassesForDuplicates(ownerLabel: String, dexBytes: ByteArray) {
            if (dexBytes.size < 112) return // Skip synthetic tiny test stubs
            val classNames = extractDexClassDescriptors(dexBytes)
            for (cls in classNames) {
                val prevOwner = seenDexClasses.put(cls, ownerLabel)
                if (prevOwner != null && prevOwner != ownerLabel) {
                    throw PackagingCompatibilityException(
                        "Duplicate DEX class definition '$cls' detected across '$prevOwner' and '$ownerLabel'."
                    )
                }
            }
        }
        for (mod in orderedModules) {
            inspectDexClassesForDuplicates("module:${mod.moduleId}", mod.dexBytes)
            for (add in mod.addEntries) {
                if (add.destinationPath.endsWith(".dex", ignoreCase = true)) {
                    inspectDexClassesForDuplicates("addEntry:${mod.moduleId}:${add.destinationPath}", add.payloadBytes)
                }
            }
        }
    }

    /**
     * Lightweight DEX class_defs descriptor extractor for duplicate class detection across injected DEXes.
     */
    private fun extractDexClassDescriptors(dexBytes: ByteArray): List<String> {
        if (dexBytes.size < 112) return emptyList()
        if (dexBytes[0] != 'd'.code.toByte() || dexBytes[1] != 'e'.code.toByte() ||
            dexBytes[2] != 'x'.code.toByte() || dexBytes[3] != '\n'.code.toByte()
        ) return emptyList()
        val buf = java.nio.ByteBuffer.wrap(dexBytes).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = buf.getInt(56)
        val stringIdsOff = buf.getInt(60)
        val typeIdsSize = buf.getInt(64)
        val typeIdsOff = buf.getInt(68)
        val classDefsSize = buf.getInt(96)
        val classDefsOff = buf.getInt(100)
        if (stringIdsSize <= 0 || typeIdsSize <= 0 || classDefsSize <= 0) return emptyList()
        if (stringIdsOff < 112 || typeIdsOff < 112 || classDefsOff < 112) return emptyList()
        if (stringIdsOff.toLong() + stringIdsSize.toLong() * 4L > dexBytes.size) return emptyList()
        if (typeIdsOff.toLong() + typeIdsSize.toLong() * 4L > dexBytes.size) return emptyList()
        if (classDefsOff.toLong() + classDefsSize.toLong() * 32L > dexBytes.size) return emptyList()

        fun readDexString(strIdx: Int): String? {
            if (strIdx !in 0 until stringIdsSize) return null
            val dataOff = buf.getInt(stringIdsOff + strIdx * 4)
            if (dataOff <= 0 || dataOff >= dexBytes.size) return null
            var p = dataOff
            // Skip ULEB128 utf16_size
            var shift = 0
            while (p < dexBytes.size && shift < 35) {
                val b = dexBytes[p++].toInt() and 0xFF
                if ((b and 0x80) == 0) break
                shift += 7
            }
            val start = p
            while (p < dexBytes.size && dexBytes[p] != 0.toByte()) p++
            return String(dexBytes, start, p - start, java.nio.charset.StandardCharsets.UTF_8)
        }

        val out = ArrayList<String>(minOf(classDefsSize, 4096))
        for (i in 0 until classDefsSize) {
            val classTypeIdx = buf.getInt(classDefsOff + i * 32)
            if (classTypeIdx !in 0 until typeIdsSize) continue
            val descStrIdx = buf.getInt(typeIdsOff + classTypeIdx * 4)
            val desc = readDexString(descStrIdx)
            if (!desc.isNullOrBlank()) out += desc
        }
        return out
    }
}
