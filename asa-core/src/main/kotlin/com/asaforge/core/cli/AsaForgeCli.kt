/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.cli

import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.WildDarknessReadOnlyValidator
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodBuilder
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import kotlin.system.exitProcess

/**
 * Asa Forge CLI for CI & offline tooling: inspect, build-afmod, build-afmod-v2, verify-afmod, patch-afmod.
 */
fun main(args: Array<String>) {
    if (args.isEmpty()) {
        System.err.println(
            "Usage:\n" +
                "  inspect <apk-or-dir>\n" +
                "  build-afmod <moduleId> <name> <version> <versionCode> <targetPkg> <entryClass> <dexPath> <soPathOrDash> <cfgPathOrDash> <privKeyDer> <pubKeyDer> <outAfmod>\n" +
                "  build-afmod-v2 <moduleId> <name> <version> <versionCode> <targetPkg> <entryClass> <dexPath> <soPathOrDash> <cfgPathOrDash> <luaDirOrDash> <assetsDirOrDash> <capsCsvOrDash> <privKeyDer> <pubKeyDer> <outAfmod>\n" +
                "  verify-afmod [--allow-unpinned-test-key] <afmodPath>\n" +
                "  patch-afmod [--allow-unpinned-test-key] [--bridge-so <path>] <targetApkOrDir> <bridgeDex> <outDir> <keystoreP12> <afmod1> [afmod2 ...]"
        )
        exitProcess(1)
    }

    when (args[0]) {
        "inspect" -> {
            val input = File(args[1])
            val splitSet = if (input.isDirectory) {
                SplitApkManager.resolveFromDirectory(input)
            } else {
                SplitApkManager.resolveFromFiles(listOf(input))
            }
            val report = ApkInspector.inspectSplitSet(splitSet)
            println("Package: ${report.manifest.packageName}")
            println("Version: ${report.manifest.versionName} (${report.manifest.versionCode})")
            println("AppComponentFactory: ${report.manifest.appComponentFactory}")
            println("DeployedModules: ${report.deployedModuleIds}")
            println("SignedVerified: ${report.signing.verified} (v3=${report.signing.v3Scheme})")
            if (report.manifest.packageName == WildDarknessReadOnlyValidator.PACKAGE_NAME) {
                val c = WildDarknessReadOnlyValidator.validate(report)
                println("WildDarkness Policy: ${c.policyMode} | Eligible: ${c.eligibleForPatching}")
            }
        }

        "build-afmod" -> {
            require(args.size >= 13) { "Expected 12 args for build-afmod." }
            val moduleId = args[1]
            val name = args[2].replace("_", " ")
            val version = args[3]
            val versionCode = args[4].toInt()
            val targetPkg = args[5]
            val entryClass = args[6]
            val dexBytes = File(args[7]).readBytes()
            val nativeLibs = if (args[8] != "-" && File(args[8]).exists()) {
                val f = File(args[8])
                mapOf(f.name to f.readBytes())
            } else emptyMap()
            val cfgJson = if (args[9] != "-" && File(args[9]).exists()) File(args[9]).readText() else null
            val privKey = PublisherTrustStore.loadEd25519PrivateKey(File(args[10]).readBytes())
            val pubKeyDer = File(args[11]).readBytes()
            val outAfmod = File(args[12])

            val afmodBytes = AfmodBuilder.buildSignedAfmod(
                moduleId = moduleId,
                name = name,
                version = version,
                versionCode = versionCode,
                author = "Asa Forge Official",
                publisherId = "asaforge-official",
                description = "Official signed .afmod module ($moduleId v$version).",
                targetPackage = targetPkg,
                compatibleVersionCodes = listOf(1L, 2L),
                entryClass = entryClass,
                dexBytes = dexBytes,
                nativeLibsArm64 = nativeLibs,
                defaultConfigJson = cfgJson,
                minAsaApiVersion = 1,
                maxAsaApiVersion = 1,
                schemaVersion = 1,
                publisherPrivateKey = privKey,
                publisherPublicKeyDer = pubKeyDer
            )
            outAfmod.parentFile?.mkdirs()
            outAfmod.writeBytes(afmodBytes)
            println("AFMOD_BUILT_OK file=${outAfmod.name} bytes=${afmodBytes.size} sha256=${ApkInspector.sha256Hex(outAfmod)}")
        }

        "build-afmod-v2" -> {
            require(args.size >= 16) { "Expected 15 args for build-afmod-v2." }
            val moduleId = args[1]
            val name = args[2].replace("_", " ")
            val version = args[3]
            val versionCode = args[4].toInt()
            val targetPkg = args[5]
            val entryClass = args[6]
            val dexBytes = File(args[7]).readBytes()
            val nativeLibs = if (args[8] != "-" && File(args[8]).exists()) {
                val f = File(args[8])
                mapOf(f.name to f.readBytes())
            } else emptyMap()
            val cfgJson = if (args[9] != "-" && File(args[9]).exists()) File(args[9]).readText() else null
            val luaScripts = readDirPayloads(args[10])
            val assets = readDirPayloads(args[11])
            val caps = if (args[12] != "-" && args[12].isNotBlank()) {
                args[12].split(',').map { it.trim() }.filter { it.isNotEmpty() }
            } else emptyList()
            val privKey = PublisherTrustStore.loadEd25519PrivateKey(File(args[13]).readBytes())
            val pubKeyDer = File(args[14]).readBytes()
            val outAfmod = File(args[15])

            val afmodBytes = AfmodBuilder.buildSignedAfmod(
                moduleId = moduleId,
                name = name,
                version = version,
                versionCode = versionCode,
                author = "Asa Forge Official",
                publisherId = "asaforge-official",
                description = "Official signed .afmod v2 module ($moduleId v$version).",
                targetPackage = targetPkg,
                compatibleVersionCodes = listOf(1L, 2L),
                entryClass = entryClass,
                dexBytes = dexBytes,
                nativeLibsArm64 = nativeLibs,
                defaultConfigJson = cfgJson,
                luaScripts = luaScripts,
                moduleAssets = assets,
                requestedCapabilities = caps,
                minAsaApiVersion = 2,
                maxAsaApiVersion = 2,
                schemaVersion = 2,
                publisherPrivateKey = privKey,
                publisherPublicKeyDer = pubKeyDer
            )
            outAfmod.parentFile?.mkdirs()
            outAfmod.writeBytes(afmodBytes)
            println("AFMOD_V2_BUILT_OK file=${outAfmod.name} lua=${luaScripts.size} assets=${assets.size} bytes=${afmodBytes.size} sha256=${ApkInspector.sha256Hex(outAfmod)}")
        }

        "verify-afmod" -> {
            val allowUnpinned = args.contains("--allow-unpinned-test-key")
            val afmodPath = args.drop(1).first { !it.startsWith("--") }
            val afmodFile = File(afmodPath)
            val parsed = AfmodParser.parseAndVerify(
                afmodBytes = afmodFile.readBytes(),
                builtinTrustedFingerprints = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
                requireValidSignature = true
            )
            if (!allowUnpinned &&
                parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_BUILTIN &&
                parsed.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_USER_PINNED
            ) {
                throw SecurityException(
                    "Untrusted publisher ${parsed.signatureReport.publisherKeySha256}. Pass --allow-unpinned-test-key for ephemeral dev keys."
                )
            }
            println(
                "AFMOD_VERIFIED_OK id=${parsed.manifest.moduleId} v=${parsed.manifest.version} " +
                    "schema=${parsed.manifest.schemaVersion} negotiatedApi=v${parsed.negotiatedApiVersion} " +
                    "trust=${parsed.signatureReport.trustLevel} pub=${parsed.signatureReport.publisherKeySha256}"
            )
        }

        "patch-afmod" -> {
            var allowUnpinned = false
            var bridgeSoPath: String? = null
            val positional = mutableListOf<String>()
            var idx = 1
            while (idx < args.size) {
                when (args[idx]) {
                    "--allow-unpinned-test-key" -> allowUnpinned = true
                    "--bridge-so" -> {
                        require(idx + 1 < args.size) { "--bridge-so requires a path" }
                        bridgeSoPath = args[++idx]
                    }
                    else -> positional += args[idx]
                }
                idx++
            }
            require(positional.size >= 5) {
                "Expected target, bridgeDex, outDir, keystore, and >=1 .afmod file."
            }
            val input = File(positional[0])
            val splitSet = if (input.isDirectory) {
                SplitApkManager.resolveFromDirectory(input)
            } else {
                SplitApkManager.resolveFromFiles(listOf(input))
            }
            val bridgeDex = File(positional[1]).readBytes()
            val outDir = File(positional[2])
            val keystore = File(positional[3])

            val bridgeNativeLibs = if (bridgeSoPath != null && File(bridgeSoPath).exists()) {
                val f = File(bridgeSoPath)
                mapOf(f.name to f.readBytes())
            } else emptyMap()

            val payloads: List<AsaModulePayload> = positional.drop(4).map { path ->
                val parsed = AfmodParser.parseAndVerify(
                    afmodBytes = File(path).readBytes(),
                    builtinTrustedFingerprints = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
                    requireValidSignature = true
                )
                parsed.modulePayload
            }

            val stagingDir = File(outDir.parentFile ?: File("."), "${outDir.name}_staging")
            val staged = SplitApkManager.stageSplitSet(splitSet, stagingDir)
            val result = MultiModulePackager.patchAndSignMultiModule(
                cleanBaselineSplitSet = staged,
                bridgeRuntimeDexBytes = bridgeDex,
                modules = payloads,
                outputDir = outDir,
                signingManager = SigningManager(keystore),
                enforcePublisherTrust = !allowUnpinned,
                bridgeNativeLibsArm64 = bridgeNativeLibs
            )
            stagingDir.deleteRecursively()

            println("AFMOD_PATCH_SUCCESS package=${result.packageName}")
            println("BridgeDex: ${result.bridgeDexName} | ModuleDexes: ${result.moduleDexById}")
            println("NativeLibs: ${result.injectedNativeLibs}")
            println("ApkVerifierOK: ${result.verifiedByApkVerifier}")
            require(result.verifiedByApkVerifier) { "Signed APK failed ApkVerifier!" }
        }

        else -> {
            System.err.println("Unknown command: ${args[0]}")
            exitProcess(2)
        }
    }
}

private fun readDirPayloads(dirPathOrDash: String): Map<String, ByteArray> {
    if (dirPathOrDash == "-") return emptyMap()
    val dir = File(dirPathOrDash)
    if (!dir.exists() || !dir.isDirectory) return emptyMap()
    val out = linkedMapOf<String, ByteArray>()
    dir.walkTopDown().filter { it.isFile }.sortedBy { it.relativeTo(dir).path }.forEach { f ->
        val rel = f.relativeTo(dir).path.replace(File.separatorChar, '/')
        out[rel] = f.readBytes()
    }
    return out
}
