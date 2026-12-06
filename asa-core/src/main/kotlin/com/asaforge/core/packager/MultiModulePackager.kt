/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.model.MultiModulePatchResult
import com.asaforge.core.model.SplitSet
import com.asaforge.core.signing.SigningManager
import com.asaforge.guard.policy.TargetAuthorizationPolicy
import com.asaforge.guard.security.Elf16KbValidator
import com.asaforge.guard.security.Sha256Util
import com.asaforge.module.deps.DependencyResolver
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.zip.ZipFile

/**
 * Clean-room Multi-Module APK Packager:
 * - Enforces TargetAuthorizationPolicy (fail-closed; blocks com.ctugames.km2 regardless of module trust).
 * - Resolves module dependency order & checks native library collisions via DependencyResolver.
 * - Validates every injected ARM64 native library for ELF64 AArch64 + 16 KB page alignment.
 * - Injects AsaBridge runtime DEX + ordered module DEXes + 16 KB aligned .so libs + runtime-config.json.
 * - Streams unmodified target APK entries with low RAM usage and uniformly signs all splits via SigningManager.
 */
object MultiModulePackager {
    const val ASA_BRIDGE_FACTORY_CLASS = "com.asaforge.bridge.runtime.AsaBridgeComponentFactory"

    private val SIGNATURE_META_REGEX =
        Regex("^META-INF/(MANIFEST\\.MF|.+\\.(SF|RSA|DSA|EC)|stamp-cert-sha256)$", RegexOption.IGNORE_CASE)

    fun patchAndSignMultiModule(
        cleanBaselineSplitSet: SplitSet,
        bridgeRuntimeDexBytes: ByteArray,
        modules: List<AsaModulePayload>,
        outputDir: File,
        signingManager: SigningManager
    ): MultiModulePatchResult {
        val baseManifest = ApkInspector.parseManifestFromApk(cleanBaselineSplitSet.baseApk)
        TargetAuthorizationPolicy.assertPatchAuthorized(baseManifest.packageName)

        val baselineInspection = ApkInspector.inspectSplitSet(cleanBaselineSplitSet)
        require(!baselineInspection.hasAsaRuntimeConfig) {
            "MultiModulePackager requires an unpatched Clean Baseline SplitSet (found existing Asa Forge runtime config)."
        }

        val canonicalOut = outputDir.canonicalFile
        cleanBaselineSplitSet.allApks.forEach { apk ->
            require(!apk.canonicalFile.path.startsWith(canonicalOut.path + File.separator)) {
                "outputDir (${canonicalOut.path}) must not be a parent of baseline APK (${apk.canonicalPath})."
            }
        }

        val orderedModules = DependencyResolver.resolveLoadOrder(modules)
        orderedModules.forEach { mod ->
            mod.nativeLibsArm64.forEach { (libName, elfBytes) ->
                val elf = Elf16KbValidator.validate(elfBytes)
                require(elf.validArm64 && elf.aligned16Kb) {
                    "Native lib '$libName' in module '${mod.moduleId}' failed Android 16 ARM64/16KB check: ${elf.error}"
                }
            }
        }

        if (outputDir.exists()) outputDir.deleteRecursively()
        outputDir.mkdirs()

        val unsignedDir = File(outputDir, "unsigned").apply { mkdirs() }
        val signedDir = File(outputDir, "signed").apply { mkdirs() }

        val unsignedBase = File(unsignedDir, "base.apk")
        val repackMeta = repackBaseWithModules(
            inputBaseApk = cleanBaselineSplitSet.baseApk,
            outputUnsignedApk = unsignedBase,
            bridgeRuntimeDexBytes = bridgeRuntimeDexBytes,
            orderedModules = orderedModules,
            packageName = baseManifest.packageName
        )

        val unsignedSplits = cleanBaselineSplitSet.splitApks.map { split ->
            val dst = File(unsignedDir, split.name)
            repackSplitStreaming(split, dst)
            dst
        }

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
            verifiedByApkVerifier = allVerified
        )
    }

    private data class BaseRepackMeta(
        val previousFactory: String?,
        val bridgeDexName: String,
        val moduleDexById: Map<String, String>,
        val injectedNativeLibs: List<String>
    )

    private fun repackBaseWithModules(
        inputBaseApk: File,
        outputUnsignedApk: File,
        bridgeRuntimeDexBytes: ByteArray,
        orderedModules: List<AsaModulePayload>,
        packageName: String
    ): BaseRepackMeta {
        var editResult: AxmlManifestEditor.EditResult? = null
        var maxDexIndex = 1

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

            val injectedLibPaths = orderedModules.flatMap { mod ->
                mod.nativeLibsArm64.keys.map { "lib/arm64-v8a/$it" }
            }.toSet()

            var nextDexCounter = maxDexIndex + 1
            val bridgeDexName = "classes${nextDexCounter++}.dex"
            val moduleDexById = linkedMapOf<String, String>()

            AlignedApkZipWriter(outputUnsignedApk.outputStream().buffered()).use { writer ->
                val e2 = zip.entries()
                while (e2.hasMoreElements()) {
                    val entry = e2.nextElement()
                    val name = entry.name
                    if (entry.isDirectory) continue
                    if (SIGNATURE_META_REGEX.matches(name)) continue
                    if (name == ApkInspector.RUNTIME_CONFIG_ASSET) continue
                    if (name in injectedLibPaths) continue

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

                // 1. Inject AsaBridge runtime DEX (uncompressed 4B aligned)
                writer.writeEntry(bridgeDexName, bridgeRuntimeDexBytes, storeUncompressed = true)

                // 2. Inject each enabled module's DEX, 16KB native libs, and default config
                for (mod in orderedModules) {
                    val dexName = "classes${nextDexCounter++}.dex"
                    moduleDexById[mod.moduleId] = dexName
                    writer.writeEntry(dexName, mod.dexBytes, storeUncompressed = true)

                    for ((libName, elfBytes) in mod.nativeLibsArm64) {
                        writer.writeEntry("lib/arm64-v8a/$libName", elfBytes, storeUncompressed = true)
                    }

                    val cfgJson = mod.defaultConfigJson
                    if (cfgJson != null) {
                        val cfgPath = "assets/asaforge/modules/${mod.moduleId}/defaults.json"
                        writer.writeEntry(
                            cfgPath,
                            cfgJson.toByteArray(StandardCharsets.UTF_8),
                            storeUncompressed = false
                        )
                    }
                }

                // 3. Inject canonical assets/asaforge/runtime-config.json
                val prevFactory = editResult?.previousFactory ?: ""
                val runtimeConfigJson = buildRuntimeConfigJson(
                    packageName = packageName,
                    delegateFactory = prevFactory,
                    bridgeDexName = bridgeDexName,
                    bridgeDexSha256 = Sha256Util.hex(bridgeRuntimeDexBytes),
                    orderedModules = orderedModules,
                    moduleDexById = moduleDexById
                )
                writer.writeEntry(
                    ApkInspector.RUNTIME_CONFIG_ASSET,
                    runtimeConfigJson.toByteArray(StandardCharsets.UTF_8),
                    storeUncompressed = false
                )
            }

            val finalEdit = requireNotNull(editResult) { "AndroidManifest.xml missing in base.apk." }
            return BaseRepackMeta(
                previousFactory = finalEdit.previousFactory,
                bridgeDexName = bridgeDexName,
                moduleDexById = moduleDexById,
                injectedNativeLibs = injectedLibPaths.sorted()
            )
        }
    }

    private fun repackSplitStreaming(inputSplit: File, outputUnsignedSplit: File) {
        ZipFile(inputSplit).use { zip ->
            AlignedApkZipWriter(outputUnsignedSplit.outputStream().buffered()).use { writer ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val entry = entries.nextElement()
                    if (entry.isDirectory) continue
                    if (SIGNATURE_META_REGEX.matches(entry.name)) continue
                    writer.copyEntryStreaming(zip, entry)
                }
            }
        }
    }

    private fun buildRuntimeConfigJson(
        packageName: String,
        delegateFactory: String,
        bridgeDexName: String,
        bridgeDexSha256: String,
        orderedModules: List<AsaModulePayload>,
        moduleDexById: Map<String, String>
    ): String {
        fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
        val modulesJson = orderedModules.joinToString(",\n") { mod ->
            val dexName = moduleDexById[mod.moduleId] ?: ""
            val dexSha = Sha256Util.hex(mod.dexBytes)
            val libsJson = mod.nativeLibsArm64.keys.joinToString(",") { "\"${esc(it)}\"" }
            """    {
      "moduleId": "${esc(mod.moduleId)}",
      "name": "${esc(mod.name)}",
      "version": "${esc(mod.version)}",
      "versionCode": ${mod.versionCode},
      "entryClass": "${esc(mod.entryClassName)}",
      "dexName": "${esc(dexName)}",
      "dexSha256": "${esc(dexSha)}",
      "nativeLibs": [$libsJson]
    }"""
        }
        return """{
  "schemaVersion": 1,
  "asaApiVersion": 1,
  "launcher": "com.asaforge.launcher",
  "targetPackage": "${esc(packageName)}",
  "delegateFactory": "${esc(delegateFactory)}",
  "bridgeDex": "${esc(bridgeDexName)}",
  "bridgeDexSha256": "${esc(bridgeDexSha256)}",
  "modules": [
$modulesJson
  ]
}
"""
    }
}
