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
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodBuilder
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import kotlin.system.exitProcess

/**
 * Asa Forge CLI for CI: inspect, build-afmod, verify-afmod, patch-afmod, and patch-multi.
 */
fun main(args: Array<String>) {
    if (args.isEmpty()) {
        System.err.println(
            "Usage:\n" +
                "  inspect <apk-or-dir>\n" +
                "  build-afmod <moduleId> <name> <version> <versionCode> <targetPkg> <entryClass> <dexPath> <soPathOrDash> <cfgPathOrDash> <privKeyDer> <pubKeyDer> <outAfmod>\n" +
                "  verify-afmod <afmodPath>\n" +
                "  patch-afmod <targetApkOrDir> <bridgeDex> <outDir> <keystoreP12> <afmod1> [afmod2 ...]"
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
                publisherPrivateKey = privKey,
                publisherPublicKeyDer = pubKeyDer
            )
            outAfmod.parentFile?.mkdirs()
            outAfmod.writeBytes(afmodBytes)
            println("AFMOD_BUILT_OK file=${outAfmod.name} bytes=${afmodBytes.size} sha256=${ApkInspector.sha256Hex(outAfmod)}")
        }

        "verify-afmod" -> {
            val afmodFile = File(args[1])
            val parsed = AfmodParser.parseAndVerify(
                afmodBytes = afmodFile.readBytes(),
                builtinTrustedFingerprints = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
                requireValidSignature = true
            )
            println("AFMOD_VERIFIED_OK id=${parsed.manifest.moduleId} v=${parsed.manifest.version} trust=${parsed.signatureReport.trustLevel} pub=${parsed.signatureReport.publisherKeySha256}")
        }

        "patch-afmod" -> {
            require(args.size >= 6) { "Expected target, bridgeDex, outDir, keystore, and >=1 .afmod file." }
            val input = File(args[1])
            val splitSet = if (input.isDirectory) {
                SplitApkManager.resolveFromDirectory(input)
            } else {
                SplitApkManager.resolveFromFiles(listOf(input))
            }
            val bridgeDex = File(args[2]).readBytes()
            val outDir = File(args[3])
            val keystore = File(args[4])

            val payloads: List<AsaModulePayload> = args.drop(5).map { path ->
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
                signingManager = SigningManager(keystore)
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
