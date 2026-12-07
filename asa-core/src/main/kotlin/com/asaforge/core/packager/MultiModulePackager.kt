/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.MultiModulePatchResult
import com.asaforge.core.model.SplitSet
import com.asaforge.core.signing.SigningManager
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.deps.DependencyResolver
import com.asaforge.module.format.AfmodRemoveEntryPolicy
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import java.nio.charset.StandardCharsets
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

        // Unified pre-packaging validation (TargetAuth, package, versionCode, ABI, live trust, 16KB ELF, host base+split .so collisions)
        PrePackagingValidator.validate(
            baselineInspection = baselineInspection,
            orderedModules = orderedModules,
            builtinTrustedFingerprints = builtinTrustedFingerprints,
            userPinnedFingerprints = userPinnedFingerprints,
            enforcePublisherTrust = enforcePublisherTrust,
            extraBridgeNativeLibs = bridgeNativeLibsArm64,
            targetRegistry = targetRegistry
        )

        if (outputDir.exists()) outputDir.deleteRecursively()
        outputDir.mkdirs()

        val unsignedDir = File(outputDir, "unsigned").apply { mkdirs() }
        val signedDir = File(outputDir, "signed").apply { mkdirs() }

        val removeEntriesSet = orderedModules
            .flatMap { AfmodRemoveEntryPolicy.validateAll(it.removeEntries) }
            .toSet()

        val splitRemovedEntries = mutableListOf<String>()
        val unsignedSplits = cleanBaselineSplitSet.splitApks.map { split ->
            val dst = File(unsignedDir, split.name)
            val removedInSplit = repackSplitStreaming(split, dst, removeEntriesSet)
            removedInSplit.forEach { splitRemovedEntries += "${split.name}:$it" }
            dst
        }

        val unsignedBase = File(unsignedDir, "base.apk")
        val repackMeta = repackBaseWithModules(
            inputBaseApk = cleanBaselineSplitSet.baseApk,
            outputUnsignedApk = unsignedBase,
            bridgeRuntimeDexBytes = bridgeRuntimeDexBytes,
            bridgeNativeLibsArm64 = bridgeNativeLibsArm64,
            orderedModules = orderedModules,
            baselineInspection = baselineInspection,
            removeEntriesSet = removeEntriesSet,
            extraRemovedEntries = splitRemovedEntries
        )

        val signedBase = File(signedDir, "base.apk")
        val signerSha256 = signingManager.signApk(unsignedBase, signedBase)
        val signedSplits = unsignedSplits.map { unsignedSplit ->
            val dst = File(signedDir, unsignedSplit.name)
            signingManager.signApk(unsignedSplit, dst)
            dst
        }

        val signedSplitSet = SplitSet(baseApk = signedBase, splitApks = signedSplits)
        val shaMap = linkedMapOf<String, String>()
        var allVerified = true
        for (apk in signedSplitSet.allApks) {
            shaMap[apk.name] = ApkInspector.sha256Hex(apk)
            if (!ApkInspector.verifySigning(apk).verified) allVerified = false
        }

        unsignedDir.deleteRecursively()

        return MultiModulePatchResult(
            packageName = baseManifest.packageName,
            originalFactory = repackMeta.previousFactory,
            patchedFactory = ASA_BRIDGE_FACTORY_CLASS,
            bridgeDexName = repackMeta.bridgeDexName,
            moduleDexById = repackMeta.moduleDexById,
            injectedNativeLibs = repackMeta.injectedNativeLibs,
            orderedModuleIds = orderedModules.map { it.moduleId },
            outputDir = signedDir,
            signedSplitSet = signedSplitSet,
            outputSha256ByName = shaMap,
            signerCertSha256 = signerSha256,
            verifiedByApkVerifier = allVerified,
            removedEntries = repackMeta.removedEntries
        )
    }

    private data class BaseRepackMeta(
        val previousFactory: String?,
        val bridgeDexName: String,
        val moduleDexById: Map<String, String>,
        val injectedNativeLibs: List<String>,
        val removedEntries: List<String>
    )

    private fun repackBaseWithModules(
        inputBaseApk: File,
        outputUnsignedApk: File,
        bridgeRuntimeDexBytes: ByteArray,
        bridgeNativeLibsArm64: Map<String, ByteArray>,
        orderedModules: List<AsaModulePayload>,
        baselineInspection: ApkInspectionReport,
        removeEntriesSet: Set<String> = emptySet(),
        extraRemovedEntries: List<String> = emptyList()
    ): BaseRepackMeta {
        val packageName = baselineInspection.manifest.packageName
        var editResult: AxmlManifestEditor.EditResult? = null
        var maxDexIndex = 1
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

                    // Remove non-code asset/raw entries explicitly declared in verified .afmod removeEntries
                    if (name in removeEntriesSet) {
                        removedEntries += name
                        continue
                    }

                    // Never silently overwrite host native libraries; PrePackagingValidator already blocks collisions
                    if (name in injectedLibPaths) {
                        throw HostNativeLibraryCollisionException(
                            "Refusing to overwrite host native library '$name' inside base.apk."
                        )
                    }

                    if (name == "AndroidManifest.xml") {
                        val rawManifest = zip.getInputStream(entry).use { it.readBytes() }
                        val edited = AxmlManifestEditor.replaceAppComponentFactory(
                            rawManifest,
                            ASA_BRIDGE_FACTORY_CLASS
                        )
                        editResult = edited
                        writer.writeEntry(name, edited.patchedBytes, storeUncompressed = false)
                    } else {
                        writer.copyEntryStreaming(zip, entry)
                    }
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

                // 3. Inject canonical assets/asaforge/runtime-config.json
                val prevFactory = editResult?.previousFactory ?: ""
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
                val allRemoved = (removedEntries + extraRemovedEntries).sorted()
                val patchManifestBytes = buildPatchManifestJson(
                    baselineInspection = baselineInspection,
                    previousFactory = prevFactory,
                    orderedModules = orderedModules,
                    payloadHashes = payloadHashes,
                    removedEntries = allRemoved
                ).toByteArray(StandardCharsets.UTF_8)
                writer.writeEntry(
                    ApkInspector.PATCH_MANIFEST_ASSET,
                    patchManifestBytes,
                    storeUncompressed = false
                )
            }

            val finalEdit = requireNotNull(editResult) { "AndroidManifest.xml missing in base.apk." }
            return BaseRepackMeta(
                previousFactory = finalEdit.previousFactory,
                bridgeDexName = bridgeDexName,
                moduleDexById = moduleDexById,
                injectedNativeLibs = injectedLibPaths.sorted(),
                removedEntries = (removedEntries + extraRemovedEntries).sorted()
            )
        }
    }

    private fun repackSplitStreaming(
        inputSplit: File,
        outputUnsignedSplit: File,
        removeEntriesSet: Set<String> = emptySet()
    ): List<String> {
        val removed = mutableListOf<String>()
        ZipFile(inputSplit).use { zip ->
            AlignedApkZipWriter(outputUnsignedSplit.outputStream().buffered()).use { writer ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (SIGNATURE_META_REGEX.matches(entry.name)) continue
                    if (entry.name in removeEntriesSet) {
                        removed += entry.name
                        continue
                    }
                    writer.copyEntryStreaming(zip, entry)
                }
            }
        }
        return removed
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
        removedEntries: List<String> = emptyList()
    ): String {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val m = baselineInspection.manifest
        val s = baselineInspection.signing
        val abisJson = baselineInspection.allAbis.sorted().joinToString(",") { "\"${esc(it)}\"" }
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
  "schemaVersion": 1,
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
    "removedEntryCount": ${removedEntries.size}
  },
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
