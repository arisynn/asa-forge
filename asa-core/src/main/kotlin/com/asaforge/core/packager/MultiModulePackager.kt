/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.AppliedApkEntryRecord
import com.asaforge.core.model.MultiModulePatchResult
import com.asaforge.core.model.SigningInfoSummary
import com.asaforge.core.model.SplitSet
import com.asaforge.core.signing.SigningManager
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.deps.DependencyResolver
import com.asaforge.module.format.AfmodApkEntryPolicy
import com.asaforge.module.model.ApkEntryMutation
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.zip.ZipFile

/**
 * Clean-room Multi-Module APK Packager:
 * - Delegates full pre-packaging checks to PrePackagingValidator (target auth, package match,
 *   versionCode, ABI, live publisher trust, API negotiation, 16 KB ELF, & host base+split .so collision).
 * - Resolves module dependency order & cross-module native library collisions via DependencyResolver.
 * - Injects AsaBridge runtime DEX (+ optional native bridge .so) + ordered module DEXes +
 *   16 KB aligned module .so libs + namespaced config/Lua/assets + canonical runtime-config.json.
 * - Streams unmodified target APK entries and uniformly signs all splits (v2/v3) via SigningManager.
 */
object MultiModulePackager {
    const val ASA_BRIDGE_FACTORY_CLASS = "com.asaforge.bridge.runtime.AsaBridgeComponentFactory"

    private val SIGNATURE_META_REGEX =
        Regex("^META-INF/(MANIFEST\\.MF|.+\\.(SF|RSA|DSA|EC)|stamp-cert-sha256)$", RegexOption.IGNORE_CASE)

    private val UTC_FMT: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).withZone(ZoneOffset.UTC)

    fun patchAndSignMultiModule(
        cleanBaselineSplitSet: SplitSet,
        bridgeRuntimeDexBytes: ByteArray,
        modules: List<AsaModulePayload>,
        outputDir: File,
        signingManager: SigningManager,
        builtinTrustedFingerprints: Set<String> = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
        userPinnedFingerprints: Set<String> = emptySet(),
        enforcePublisherTrust: Boolean = true,
        bridgeNativeLibsArm64: Map<String, ByteArray> = emptyMap(),
        targetRegistry: TargetRegistryStore = TargetRegistryStore()
    ): MultiModulePatchResult {
        val baseManifest = ApkInspector.parseManifestFromApk(cleanBaselineSplitSet.baseApk)
        val baselineInspection = ApkInspector.inspectSplitSet(cleanBaselineSplitSet)

        // Ensure clean baseline is not already patched
        require(!baselineInspection.hasAsaRuntimeConfig) {
            "MultiModulePackager requires an unpatched Clean Baseline SplitSet (found existing Asa Forge runtime config)."
        }

        // Guard against outputDir overlapping baseline inputs
        val canonicalOut = outputDir.canonicalFile
        cleanBaselineSplitSet.allApks.forEach { apk ->
            require(!apk.canonicalFile.path.startsWith(canonicalOut.path + File.separator)) {
                "outputDir (${canonicalOut.path}) must not be a parent of baseline APK (${apk.canonicalPath})."
            }
        }

        val orderedModules = DependencyResolver.resolveLoadOrder(modules)

        // Unified pre-packaging validation (TargetAuth, package, versionCode, ABI, live trust, 16KB ELF, entry ops, collisions)
        PrePackagingValidator.validate(
            baselineInspection = baselineInspection,
            orderedModules = orderedModules,
            builtinTrustedFingerprints = builtinTrustedFingerprints,
            userPinnedFingerprints = userPinnedFingerprints,
            enforcePublisherTrust = enforcePublisherTrust,
            extraBridgeNativeLibs = bridgeNativeLibsArm64,
            targetRegistry = targetRegistry
        )

        // Resolve canonical APK targets ("base.apk" or split.name) for addEntries, replaceEntries, removeEntries
        val splitSummaryByFileName = baselineInspection.splits.associateBy { it.fileName }
        fun resolveCanonicalTargetApk(rawTarget: String): String {
            val clean = rawTarget.trim()
            if (clean.equals(ApkEntryMutation.DEFAULT_TARGET_APK, ignoreCase = true) ||
                clean.equals("base", ignoreCase = true) ||
                clean.equals(cleanBaselineSplitSet.baseApk.name, ignoreCase = true)
            ) {
                return ApkEntryMutation.DEFAULT_TARGET_APK
            }
            val byFile = cleanBaselineSplitSet.splitApks.firstOrNull { it.name.equals(clean, ignoreCase = true) }
            if (byFile != null) return byFile.name
            val bySplitName = cleanBaselineSplitSet.splitApks.firstOrNull { sp ->
                val sn = splitSummaryByFileName[sp.name]?.splitName
                !sn.isNullOrBlank() && (sn.equals(clean, ignoreCase = true) || "split_$sn.apk".equals(clean, ignoreCase = true))
            }
            if (bySplitName != null) return bySplitName.name
            throw ApkEntryMutationException("Unable to resolve target APK '$rawTarget' in split set.")
        }

        val addByApk = LinkedHashMap<String, MutableMap<String, ApkEntryMutation>>()
        val replaceByApk = LinkedHashMap<String, MutableMap<String, ApkEntryMutation>>()
        val removeByApk = LinkedHashMap<String, MutableSet<String>>()
        val globalRemovals = LinkedHashSet<String>()

        for (mod in orderedModules) {
            for (add in mod.addEntries) {
                val apkKey = resolveCanonicalTargetApk(add.targetApk)
                addByApk.getOrPut(apkKey) { LinkedHashMap() }[add.destinationPath] = add
            }
            for (rep in mod.replaceEntries) {
                val apkKey = resolveCanonicalTargetApk(rep.targetApk)
                replaceByApk.getOrPut(apkKey) { LinkedHashMap() }[rep.destinationPath] = rep
            }
            for (rem in mod.effectiveRemovals()) {
                val rawTarget = rem.targetApk
                if (rawTarget.isNullOrBlank()) {
                    globalRemovals += rem.destinationPath
                } else {
                    val apkKey = resolveCanonicalTargetApk(rawTarget)
                    removeByApk.getOrPut(apkKey) { LinkedHashSet() } += rem.destinationPath
                }
            }
        }

        // Atomic staging workspace: existing outputDir is untouched unless repack + sign + verify ALL succeed!
        val parentDir = outputDir.canonicalFile.parentFile ?: File(".")
        parentDir.mkdirs()
        val workDir = File(parentDir, "${outputDir.name}.work_${System.nanoTime()}")
        workDir.mkdirs()

        try {
            val unsignedDir = File(workDir, "unsigned").apply { mkdirs() }
            val workSignedDir = File(workDir, "signed").apply { mkdirs() }

            val splitRemovedEntries = mutableListOf<String>()
            val splitAddedRecords = mutableListOf<AppliedApkEntryRecord>()
            val splitReplacedRecords = mutableListOf<AppliedApkEntryRecord>()
            val splitPayloadHashes = linkedMapOf<String, String>()

            val unsignedSplits = cleanBaselineSplitSet.splitApks.map { split ->
                val dst = File(unsignedDir, split.name)
                val splitRemSet = globalRemovals + (removeByApk[split.name] ?: emptySet())
                val splitAdds = addByApk[split.name] ?: emptyMap()
                val splitReplaces = replaceByApk[split.name] ?: emptyMap()
                val splitMeta = repackSplitStreaming(
                    inputSplit = split,
                    outputUnsignedSplit = dst,
                    removeEntriesSet = splitRemSet,
                    addEntries = splitAdds,
                    replaceEntries = splitReplaces
                )
                splitMeta.removedEntries.forEach { splitRemovedEntries += "${split.name}:$it" }
                splitAddedRecords += splitMeta.addedEntries
                splitReplacedRecords += splitMeta.replacedEntries
                splitPayloadHashes.putAll(splitMeta.payloadHashes)
                dst
            }

            val unsignedBase = File(unsignedDir, "base.apk")
            val baseRemSet = globalRemovals + (removeByApk[ApkEntryMutation.DEFAULT_TARGET_APK] ?: emptySet())
            val baseAdds = addByApk[ApkEntryMutation.DEFAULT_TARGET_APK] ?: emptyMap()
            val baseReplaces = replaceByApk[ApkEntryMutation.DEFAULT_TARGET_APK] ?: emptyMap()

            val repackMeta = repackBaseWithModules(
                inputBaseApk = cleanBaselineSplitSet.baseApk,
                outputUnsignedApk = unsignedBase,
                bridgeRuntimeDexBytes = bridgeRuntimeDexBytes,
                bridgeNativeLibsArm64 = bridgeNativeLibsArm64,
                orderedModules = orderedModules,
                baselineInspection = baselineInspection,
                removeEntriesSet = baseRemSet,
                addEntries = baseAdds,
                replaceEntries = baseReplaces,
                extraAddedEntries = splitAddedRecords,
                extraReplacedEntries = splitReplacedRecords,
                extraRemovedEntries = splitRemovedEntries,
                extraPayloadHashes = splitPayloadHashes
            )

            val workSignedBase = File(workSignedDir, "base.apk")
            val signerSha256 = signingManager.signApk(unsignedBase, workSignedBase)
            val workSignedSplits = unsignedSplits.map { unsignedSplit ->
                val dst = File(workSignedDir, unsignedSplit.name)
                signingManager.signApk(unsignedSplit, dst)
                dst
            }

            val workSignedSplitSet = SplitSet(baseApk = workSignedBase, splitApks = workSignedSplits)
            val shaMap = linkedMapOf<String, String>()
            val signingSummaries = linkedMapOf<String, SigningInfoSummary>()
            var allVerified = true
            val certMismatches = mutableListOf<String>()
            for (apk in workSignedSplitSet.allApks) {
                shaMap[apk.name] = ApkInspector.sha256Hex(apk)
                val sigInfo = ApkInspector.verifySigning(apk)
                signingSummaries[apk.name] = sigInfo
                if (!sigInfo.verified) allVerified = false
                if (sigInfo.verified && !sigInfo.signerCertSha256.equals(signerSha256, ignoreCase = true)) {
                    certMismatches += "${apk.name}(${sigInfo.signerCertSha256} != $signerSha256)"
                }
            }

            // Post-repack manifest consistency verification on signed base.apk
            val finalBaseManifest = ApkInspector.parseManifestFromApk(workSignedBase)
            if (finalBaseManifest.packageName != baseManifest.packageName) {
                throw IllegalStateException(
                    "Manifest packageName mismatch after repack (rolled back): expected '${baseManifest.packageName}', got '${finalBaseManifest.packageName}'."
                )
            }
            if (finalBaseManifest.appComponentFactory != ASA_BRIDGE_FACTORY_CLASS) {
                throw IllegalStateException(
                    "Manifest appComponentFactory verification failed after repack (rolled back): got '${finalBaseManifest.appComponentFactory}'."
                )
            }

            val hashVerification = ApkInspector.verifyPatchedPayloadHashes(workSignedSplitSet)
            if (!allVerified || certMismatches.isNotEmpty()) {
                val failedApks = signingSummaries.filterValues { !it.verified }.entries.joinToString("; ") { (k, v) ->
                    "$k: ${v.errors.joinToString(",")}"
                }
                throw IllegalStateException(
                    "APK signature verification failed after re-signing (rolled back): failed=[$failedApks] certMismatches=$certMismatches"
                )
            }
            if (!hashVerification.allMatched) {
                throw IllegalStateException(
                    "Patched payload SHA-256 integrity verification failed (rolled back): " +
                        "missing=${hashVerification.missingEntries}, mismatched=${hashVerification.mismatchedEntries}"
                )
            }

            unsignedDir.deleteRecursively()

            // Atomic commit with backup/rollback protection for any pre-existing outputDir
            val backupDir = if (outputDir.exists()) {
                File(parentDir, "${outputDir.name}.rollback_bak_${System.nanoTime()}")
            } else null

            try {
                if (backupDir != null) {
                    moveDirectoryRobust(outputDir, backupDir)
                }
                outputDir.mkdirs()
                val finalSignedDir = File(outputDir, "signed")
                moveDirectoryRobust(workSignedDir, finalSignedDir)
                backupDir?.deleteRecursively()
            } catch (swapErr: Throwable) {
                outputDir.deleteRecursively()
                if (backupDir != null && backupDir.exists()) {
                    runCatching { moveDirectoryRobust(backupDir, outputDir) }
                }
                throw IllegalStateException("Failed to commit patched output (previous output restored): ${swapErr.message}", swapErr)
            }

            val finalSignedDir = File(outputDir, "signed")
            val finalBase = File(finalSignedDir, "base.apk")
            val finalSplits = workSignedSplits.map { File(finalSignedDir, it.name) }
            val finalSplitSet = SplitSet(baseApk = finalBase, splitApks = finalSplits)

            return MultiModulePatchResult(
                packageName = baseManifest.packageName,
                originalFactory = repackMeta.previousFactory,
                patchedFactory = ASA_BRIDGE_FACTORY_CLASS,
                bridgeDexName = repackMeta.bridgeDexName,
                moduleDexById = repackMeta.moduleDexById,
                injectedNativeLibs = repackMeta.injectedNativeLibs,
                orderedModuleIds = orderedModules.map { it.moduleId },
                outputDir = finalSignedDir,
                signedSplitSet = finalSplitSet,
                outputSha256ByName = shaMap,
                signerCertSha256 = signerSha256,
                verifiedByApkVerifier = allVerified,
                addedEntries = repackMeta.addedEntries,
                replacedEntries = repackMeta.replacedEntries,
                removedEntries = repackMeta.removedEntries,
                payloadHashVerification = hashVerification,
                targetApkNames = finalSplitSet.allApks.map { it.name },
                signingSummariesByApk = signingSummaries
            )
        } finally {
            workDir.deleteRecursively()
        }
    }

    private fun moveDirectoryRobust(src: File, dst: File) {
        if (src.renameTo(dst)) return
        try {
            Files.move(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING)
            return
        } catch (_: Exception) {
            // Fallback across filesystems: recursive copy then delete
        }
        src.copyRecursively(dst, overwrite = true)
        src.deleteRecursively()
    }

    private fun shouldStoreMutatedUncompressed(destPath: String, hint: Boolean?): Boolean {
        val lower = destPath.lowercase(Locale.ROOT)
        if (lower.endsWith(".so")) return true
        if (lower.endsWith(".dex")) return true
        if (lower == "resources.arsc") return true
        return hint ?: false
    }

    private data class BaseRepackMeta(
        val previousFactory: String?,
        val bridgeDexName: String,
        val moduleDexById: Map<String, String>,
        val injectedNativeLibs: List<String>,
        val addedEntries: List<AppliedApkEntryRecord>,
        val replacedEntries: List<AppliedApkEntryRecord>,
        val removedEntries: List<String>
    )

    private data class SplitRepackMeta(
        val addedEntries: List<AppliedApkEntryRecord>,
        val replacedEntries: List<AppliedApkEntryRecord>,
        val removedEntries: List<String>,
        val payloadHashes: Map<String, String>
    )

    private fun repackBaseWithModules(
        inputBaseApk: File,
        outputUnsignedApk: File,
        bridgeRuntimeDexBytes: ByteArray,
        bridgeNativeLibsArm64: Map<String, ByteArray>,
        orderedModules: List<AsaModulePayload>,
        baselineInspection: ApkInspectionReport,
        removeEntriesSet: Set<String> = emptySet(),
        addEntries: Map<String, ApkEntryMutation> = emptyMap(),
        replaceEntries: Map<String, ApkEntryMutation> = emptyMap(),
        extraAddedEntries: List<AppliedApkEntryRecord> = emptyList(),
        extraReplacedEntries: List<AppliedApkEntryRecord> = emptyList(),
        extraRemovedEntries: List<String> = emptyList(),
        extraPayloadHashes: Map<String, String> = emptyMap()
    ): BaseRepackMeta {
        val packageName = baselineInspection.manifest.packageName
        var editResult: AxmlManifestEditor.EditResult? = null
        var maxDexIndex = 1
        val addedEntries = mutableListOf<AppliedApkEntryRecord>()
        val replacedEntries = mutableListOf<AppliedApkEntryRecord>()
        val removedEntries = mutableListOf<String>()

        ZipFile(inputBaseApk).use { zip ->
            val e1 = zip.entries()
            while (e1.hasMoreElements()) {
                val name = e1.nextElement().name
                if (name == "classes.dex") {
                    maxDexIndex = maxOf(maxDexIndex, 1)
                } else {
                    val m = Regex("^classes(\\d+)\\.dex$").matchEntire(name)
                    if (m != null) maxDexIndex = maxOf(maxDexIndex, m.groupValues[1].toInt())
                }
            }
            for (addedName in addEntries.keys) {
                if (addedName == "classes.dex") {
                    maxDexIndex = maxOf(maxDexIndex, 1)
                } else {
                    val m = Regex("^classes(\\d+)\\.dex$").matchEntire(addedName)
                    if (m != null) maxDexIndex = maxOf(maxDexIndex, m.groupValues[1].toInt())
                }
            }

            val injectedLibPaths = buildSet {
                bridgeNativeLibsArm64.keys.forEach { add("lib/arm64-v8a/$it") }
                orderedModules.forEach { mod ->
                    mod.nativeLibsArm64.keys.forEach { add("lib/arm64-v8a/$it") }
                }
            }

            var nextDexCounter = maxDexIndex + 1
            val bridgeDexName = "classes${nextDexCounter++}.dex"
            val moduleDexById = linkedMapOf<String, String>()
            val payloadHashes = linkedMapOf<String, String>()
            payloadHashes.putAll(extraPayloadHashes)
            val appliedReplaceKeys = HashSet<String>()

            AlignedApkZipWriter(outputUnsignedApk.outputStream().buffered()).use { writer ->
                val e2 = zip.entries()
                while (e2.hasMoreElements()) {
                    val entry = e2.nextElement()
                    val name = entry.name
                    if (entry.isDirectory) continue
                    if (SIGNATURE_META_REGEX.matches(name)) continue
                    if (name == ApkInspector.RUNTIME_CONFIG_ASSET ||
                        name == ApkInspector.PATCH_MANIFEST_ASSET ||
                        name == ApkInspector.DIAGNOSTICS_CONFIG_ASSET
                    ) continue

                    // Remove entries explicitly declared in verified .afmod removeEntries
                    if (name in removeEntriesSet) {
                        removedEntries += name
                        continue
                    }

                    // Never silently overwrite host native libraries via module nativeLibsArm64
                    if (name in injectedLibPaths) {
                        throw HostNativeLibraryCollisionException(
                            "Refusing to overwrite host native library '$name' inside base.apk."
                        )
                    }

                    val replacement = replaceEntries[name]
                    if (name == "AndroidManifest.xml") {
                        val rawManifest = if (replacement != null) {
                            appliedReplaceKeys += name
                            replacement.payloadBytes
                        } else {
                            zip.getInputStream(entry).use { it.readBytes() }
                        }
                        val edited = AxmlManifestEditor.replaceAppComponentFactory(
                            rawManifest,
                            ASA_BRIDGE_FACTORY_CLASS
                        )
                        editResult = edited
                        writer.writeEntry(name, edited.patchedBytes, storeUncompressed = false)
                        if (replacement != null) {
                            val finalSha = Sha256Util.hex(edited.patchedBytes)
                            replacedEntries += AppliedApkEntryRecord(
                                targetApk = ApkEntryMutation.DEFAULT_TARGET_APK,
                                destinationPath = name,
                                sha256 = finalSha,
                                sizeBytes = edited.patchedBytes.size.toLong()
                            )
                            payloadHashes[name] = finalSha
                        }
                    } else if (replacement != null) {
                        appliedReplaceKeys += name
                        val store = shouldStoreMutatedUncompressed(name, replacement.storeUncompressed)
                        writer.writeEntry(name, replacement.payloadBytes, storeUncompressed = store)
                        val sha = Sha256Util.hex(replacement.payloadBytes)
                        replacedEntries += AppliedApkEntryRecord(
                            targetApk = ApkEntryMutation.DEFAULT_TARGET_APK,
                            destinationPath = name,
                            sha256 = sha,
                            sizeBytes = replacement.payloadBytes.size.toLong()
                        )
                        payloadHashes[name] = sha
                    } else {
                        writer.copyEntryStreaming(zip, entry)
                    }
                }

                // Ensure every declared base.apk replacement actually matched an existing entry
                val unappliedReplaces = replaceEntries.keys - appliedReplaceKeys
                if (unappliedReplaces.isNotEmpty()) {
                    throw ApkEntryMutationException(
                        "replaceEntries target(s) not found in base.apk: $unappliedReplaces"
                    )
                }

                // 0. Write targeted addEntries into base.apk at their exact destinationPath
                for ((destPath, addItem) in addEntries.toSortedMap()) {
                    val store = shouldStoreMutatedUncompressed(destPath, addItem.storeUncompressed)
                    writer.writeEntry(destPath, addItem.payloadBytes, storeUncompressed = store)
                    val sha = Sha256Util.hex(addItem.payloadBytes)
                    addedEntries += AppliedApkEntryRecord(
                        targetApk = ApkEntryMutation.DEFAULT_TARGET_APK,
                        destinationPath = destPath,
                        sha256 = sha,
                        sizeBytes = addItem.payloadBytes.size.toLong()
                    )
                    payloadHashes[destPath] = sha
                }

                // 1. Inject AsaBridge runtime DEX (uncompressed 4B aligned) & optional native bridge lib (16KB aligned)
                writer.writeEntry(bridgeDexName, bridgeRuntimeDexBytes, storeUncompressed = true)
                payloadHashes[bridgeDexName] = Sha256Util.hex(bridgeRuntimeDexBytes)
                for ((libName, elfBytes) in bridgeNativeLibsArm64.toSortedMap()) {
                    val libPath = "lib/arm64-v8a/$libName"
                    writer.writeEntry(libPath, elfBytes, storeUncompressed = true)
                    payloadHashes[libPath] = Sha256Util.hex(elfBytes)
                }

                // 2. Inject each enabled module's DEX, 16KB native libs, config, Lua scripts, and namespaced assets
                for (mod in orderedModules) {
                    val dexName = "classes${nextDexCounter++}.dex"
                    moduleDexById[mod.moduleId] = dexName
                    writer.writeEntry(dexName, mod.dexBytes, storeUncompressed = true)
                    payloadHashes[dexName] = Sha256Util.hex(mod.dexBytes)

                    for ((libName, elfBytes) in mod.nativeLibsArm64.toSortedMap()) {
                        val libPath = "lib/arm64-v8a/$libName"
                        writer.writeEntry(libPath, elfBytes, storeUncompressed = true)
                        payloadHashes[libPath] = Sha256Util.hex(elfBytes)
                    }

                    val cfgJson = mod.defaultConfigJson
                    if (cfgJson != null) {
                        val cfgPath = "assets/asaforge/modules/${mod.moduleId}/defaults.json"
                        val cfgBytes = cfgJson.toByteArray(StandardCharsets.UTF_8)
                        writer.writeEntry(cfgPath, cfgBytes, storeUncompressed = false)
                        payloadHashes[cfgPath] = Sha256Util.hex(cfgBytes)
                    }

                    for ((relLua, scriptBytes) in mod.luaScripts.toSortedMap()) {
                        val luaPath = "assets/asaforge/modules/${mod.moduleId}/lua/$relLua"
                        writer.writeEntry(luaPath, scriptBytes, storeUncompressed = false)
                        payloadHashes[luaPath] = Sha256Util.hex(scriptBytes)
                    }

                    for ((relAsset, assetBytes) in mod.moduleAssets.toSortedMap()) {
                        val assetPath = "assets/asaforge/modules/${mod.moduleId}/assets/$relAsset"
                        writer.writeEntry(assetPath, assetBytes, storeUncompressed = false)
                        payloadHashes[assetPath] = Sha256Util.hex(assetBytes)
                    }
                }

                // 3. Inject canonical assets/asaforge/runtime-config.json (normalize shorthand ".Factory" against packageName!)
                val prevFactory = AxmlManifestEditor.normalizeComponentClassName(editResult?.previousFactory, packageName)
                val runtimeConfigJson = buildRuntimeConfigJson(
                    packageName = packageName,
                    delegateFactory = prevFactory,
                    bridgeDexName = bridgeDexName,
                    bridgeDexSha256 = Sha256Util.hex(bridgeRuntimeDexBytes),
                    bridgeNativeLibs = bridgeNativeLibsArm64.keys.sorted(),
                    orderedModules = orderedModules,
                    moduleDexById = moduleDexById
                )
                val runtimeConfigBytes = runtimeConfigJson.toByteArray(StandardCharsets.UTF_8)
                writer.writeEntry(
                    ApkInspector.RUNTIME_CONFIG_ASSET,
                    runtimeConfigBytes,
                    storeUncompressed = false
                )
                payloadHashes[ApkInspector.RUNTIME_CONFIG_ASSET] = Sha256Util.hex(runtimeConfigBytes)

                // 4. Inject assets/asaforge/diagnostics-config.json (offline diagnostics & launcher config)
                val diagnosticsConfigBytes = buildDiagnosticsConfigJson(
                    packageName = packageName
                ).toByteArray(StandardCharsets.UTF_8)
                writer.writeEntry(
                    ApkInspector.DIAGNOSTICS_CONFIG_ASSET,
                    diagnosticsConfigBytes,
                    storeUncompressed = false
                )
                payloadHashes[ApkInspector.DIAGNOSTICS_CONFIG_ASSET] = Sha256Util.hex(diagnosticsConfigBytes)

                // 5. Inject canonical assets/asaforge/patch-manifest.json (Android config, validation, signatures & SHA-256 hashes)
                val allAdded = (addedEntries + extraAddedEntries).sortedWith(compareBy({ it.targetApk }, { it.destinationPath }))
                val allReplaced = (replacedEntries + extraReplacedEntries).sortedWith(compareBy({ it.targetApk }, { it.destinationPath }))
                val allRemoved = (removedEntries + extraRemovedEntries).sorted()
                val patchManifestBytes = buildPatchManifestJson(
                    baselineInspection = baselineInspection,
                    previousFactory = prevFactory,
                    orderedModules = orderedModules,
                    payloadHashes = payloadHashes,
                    addedEntries = allAdded,
                    replacedEntries = allReplaced,
                    removedEntries = allRemoved
                ).toByteArray(StandardCharsets.UTF_8)
                writer.writeEntry(
                    ApkInspector.PATCH_MANIFEST_ASSET,
                    patchManifestBytes,
                    storeUncompressed = false
                )
            }

            val finalEdit = requireNotNull(editResult) { "AndroidManifest.xml missing in base.apk." }
            val normalizedPrevFactory = AxmlManifestEditor.normalizeComponentClassName(finalEdit.previousFactory, packageName)
                .ifBlank { null }
            val allAdded = (addedEntries + extraAddedEntries).sortedWith(compareBy({ it.targetApk }, { it.destinationPath }))
            val allReplaced = (replacedEntries + extraReplacedEntries).sortedWith(compareBy({ it.targetApk }, { it.destinationPath }))
            return BaseRepackMeta(
                previousFactory = normalizedPrevFactory,
                bridgeDexName = bridgeDexName,
                moduleDexById = moduleDexById,
                injectedNativeLibs = injectedLibPaths.sorted(),
                addedEntries = allAdded,
                replacedEntries = allReplaced,
                removedEntries = (removedEntries + extraRemovedEntries).sorted()
            )
        }
    }

    private fun repackSplitStreaming(
        inputSplit: File,
        outputUnsignedSplit: File,
        removeEntriesSet: Set<String> = emptySet(),
        addEntries: Map<String, ApkEntryMutation> = emptyMap(),
        replaceEntries: Map<String, ApkEntryMutation> = emptyMap()
    ): SplitRepackMeta {
        val removed = mutableListOf<String>()
        val added = mutableListOf<AppliedApkEntryRecord>()
        val replaced = mutableListOf<AppliedApkEntryRecord>()
        val hashes = linkedMapOf<String, String>()
        val appliedReplaces = HashSet<String>()

        ZipFile(inputSplit).use { zip ->
            AlignedApkZipWriter(outputUnsignedSplit.outputStream().buffered()).use { writer ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    val name = entry.name
                    if (entry.isDirectory) continue
                    if (SIGNATURE_META_REGEX.matches(name)) continue
                    if (name in removeEntriesSet) {
                        removed += name
                        continue
                    }
                    val rep = replaceEntries[name]
                    if (rep != null) {
                        appliedReplaces += name
                        val store = shouldStoreMutatedUncompressed(name, rep.storeUncompressed)
                        writer.writeEntry(name, rep.payloadBytes, storeUncompressed = store)
                        val sha = Sha256Util.hex(rep.payloadBytes)
                        replaced += AppliedApkEntryRecord(
                            targetApk = inputSplit.name,
                            destinationPath = name,
                            sha256 = sha,
                            sizeBytes = rep.payloadBytes.size.toLong()
                        )
                        hashes["${inputSplit.name}:$name"] = sha
                    } else {
                        writer.copyEntryStreaming(zip, entry)
                    }
                }
                val unapplied = replaceEntries.keys - appliedReplaces
                if (unapplied.isNotEmpty()) {
                    throw ApkEntryMutationException(
                        "replaceEntries target(s) not found in split '${inputSplit.name}': $unapplied"
                    )
                }
                for ((destPath, addItem) in addEntries.toSortedMap()) {
                    val store = shouldStoreMutatedUncompressed(destPath, addItem.storeUncompressed)
                    writer.writeEntry(destPath, addItem.payloadBytes, storeUncompressed = store)
                    val sha = Sha256Util.hex(addItem.payloadBytes)
                    added += AppliedApkEntryRecord(
                        targetApk = inputSplit.name,
                        destinationPath = destPath,
                        sha256 = sha,
                        sizeBytes = addItem.payloadBytes.size.toLong()
                    )
                    hashes["${inputSplit.name}:$destPath"] = sha
                }
            }
        }
        return SplitRepackMeta(
            addedEntries = added,
            replacedEntries = replaced,
            removedEntries = removed,
            payloadHashes = hashes
        )
    }

    private fun buildDiagnosticsConfigJson(packageName: String): String {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        return """{
  "schemaVersion": 1,
  "launcherPackage": "com.asaforge.launcher",
  "targetPackage": "${esc(packageName)}",
  "diagnosticsEnabled": true,
  "verifyPayloadHashesOnBoot": true,
  "healthyBootDelayMs": 3000,
  "safeModeCrashThreshold": 2,
  "offlineOnly": true
}
"""
    }

    private fun buildPatchManifestJson(
        baselineInspection: ApkInspectionReport,
        previousFactory: String,
        orderedModules: List<AsaModulePayload>,
        payloadHashes: Map<String, String>,
        addedEntries: List<AppliedApkEntryRecord> = emptyList(),
        replacedEntries: List<AppliedApkEntryRecord> = emptyList(),
        removedEntries: List<String> = emptyList()
    ): String {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val m = baselineInspection.manifest
        val s = baselineInspection.signing
        val abisJson = baselineInspection.allAbis.sorted().joinToString(",") { "\"${esc(it)}\"" }
        fun formatAppliedArray(items: List<AppliedApkEntryRecord>): String =
            items.joinToString(",\n") { rec ->
                """    {"targetApk":"${esc(rec.targetApk)}","destinationPath":"${esc(rec.destinationPath)}","sizeBytes":${rec.sizeBytes},"sha256":"${esc(rec.sha256)}"}"""
            }
        val addedJson = formatAppliedArray(addedEntries)
        val replacedJson = formatAppliedArray(replacedEntries)
        val removedJson = removedEntries.joinToString(",") { "\"${esc(it)}\"" }
        val modSigsJson = orderedModules.joinToString(",\n") { mod ->
            """      {
        "moduleId": "${esc(mod.moduleId)}",
        "version": "${esc(mod.version)}",
        "versionCode": ${mod.versionCode},
        "publisherKeySha256": "${esc(mod.publisherKeySha256)}",
        "publisherTrustLevel": "${esc(mod.publisherTrustLevel)}"
      }"""
        }
        val hashesJson = payloadHashes.entries.joinToString(",\n") { (path, sha) ->
            """    "${esc(path)}": "${esc(sha)}""""
        }
        return """{
  "schemaVersion": 2,
  "patchedAtUtc": "${UTC_FMT.format(Instant.now())}",
  "androidConfig": {
    "packageName": "${esc(m.packageName)}",
    "versionName": "${esc(m.versionName)}",
    "versionCode": ${m.versionCode},
    "minSdk": ${m.minSdk ?: -1},
    "targetSdk": ${m.targetSdk ?: -1},
    "abis": [$abisJson],
    "splitCount": ${baselineInspection.splits.size},
    "extractNativeLibs": ${m.extractNativeLibs?.toString() ?: "null"},
    "previousFactory": "${esc(previousFactory)}",
    "patchedFactory": "${esc(ASA_BRIDGE_FACTORY_CLASS)}"
  },
  "patchValidation": {
    "elf16KbVerified": true,
    "dexAligned4B": true,
    "manifestFactoryDelegated": true,
    "hostCollisionChecked": true,
    "moduleCount": ${orderedModules.size},
    "addedEntryCount": ${addedEntries.size},
    "replacedEntryCount": ${replacedEntries.size},
    "removedEntryCount": ${removedEntries.size}
  },
  "addedEntries": [
$addedJson
  ],
  "replacedEntries": [
$replacedJson
  ],
  "removedEntries": [$removedJson],
  "signatureVerification": {
    "baseline": {
      "verified": ${s.verified},
      "v1Scheme": ${s.v1Scheme},
      "v2Scheme": ${s.v2Scheme},
      "v3Scheme": ${s.v3Scheme},
      "signerSubjectDn": "${esc(s.signerSubjectDn ?: "")}",
      "signerIssuerDn": "${esc(s.signerIssuerDn ?: "")}",
      "certSerialHex": "${esc(s.certSerialHex ?: "")}",
      "signerCertSha256": "${esc(s.signerCertSha256 ?: "")}"
    },
    "modules": [
$modSigsJson
    ]
  },
  "payloadSha256": {
$hashesJson
  }
}
"""
    }

    private fun buildRuntimeConfigJson(
        packageName: String,
        delegateFactory: String,
        bridgeDexName: String,
        bridgeDexSha256: String,
        bridgeNativeLibs: List<String>,
        orderedModules: List<AsaModulePayload>,
        moduleDexById: Map<String, String>
    ): String {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val maxApi = orderedModules.maxOfOrNull { it.negotiatedApiVersion } ?: 1
        val bridgeLibsJson = bridgeNativeLibs.joinToString(",") { "\"${esc(it)}\"" }
        val modulesJson = orderedModules.joinToString(",\n") { mod ->
            val dexName = moduleDexById[mod.moduleId] ?: ""
            val dexSha = Sha256Util.hex(mod.dexBytes)
            val libsJson = mod.nativeLibsArm64.keys.sorted().joinToString(",") { "\"${esc(it)}\"" }
            val luaJson = mod.luaScripts.keys.sorted().joinToString(",") { "\"${esc(it)}\"" }
            val assetsJson = mod.moduleAssets.keys.sorted().joinToString(",") { "\"${esc(it)}\"" }
            val capsJson = mod.requestedCapabilities.joinToString(",") { "\"${esc(it)}\"" }
            """    {
      "moduleId": "${esc(mod.moduleId)}",
      "name": "${esc(mod.name)}",
      "version": "${esc(mod.version)}",
      "versionCode": ${mod.versionCode},
      "negotiatedApiVersion": ${mod.negotiatedApiVersion},
      "entryClass": "${esc(mod.entryClassName)}",
      "dexName": "${esc(dexName)}",
      "dexSha256": "${esc(dexSha)}",
      "nativeLibs": [$libsJson],
      "luaScripts": [$luaJson],
      "assets": [$assetsJson],
      "requestedCapabilities": [$capsJson]
    }"""
        }
        return """{
  "schemaVersion": 2,
  "asaApiVersion": $maxApi,
  "launcher": "com.asaforge.launcher",
  "targetPackage": "${esc(packageName)}",
  "delegateFactory": "${esc(delegateFactory)}",
  "bridgeDex": "${esc(bridgeDexName)}",
  "bridgeDexSha256": "${esc(bridgeDexSha256)}",
  "bridgeNativeLibs": [$bridgeLibsJson],
  "modules": [
$modulesJson
  ]
}
"""
    }
}
