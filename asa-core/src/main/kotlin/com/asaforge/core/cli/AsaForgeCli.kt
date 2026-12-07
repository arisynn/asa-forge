/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.cli

import com.asaforge.core.inspector.ApkInspectionReportExporter
import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.InspectionExportFormat
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.packager.MultiModulePackager
import com.asaforge.core.signing.SigningManager
import com.asaforge.core.split.SplitApkManager
import com.asaforge.guard.policy.SignedTargetPack
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import com.asaforge.guard.policy.TargetRegistryStore
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonParser
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.module.format.AfmodBuilder
import com.asaforge.module.format.AfmodParser
import com.asaforge.module.model.ApkEntryMutation
import com.asaforge.module.model.ApkEntryOperation
import com.asaforge.module.model.ApkEntryRemoval
import com.asaforge.module.model.AsaModulePayload
import java.io.File
import java.nio.file.Files
import kotlin.system.exitProcess

/**
 * Asa Forge CLI v2 for CI & offline ecosystem tooling:
 * inspect, inspect-target, build-afmod, build-afmod-v2, verify-afmod, patch-afmod,
 * sign-target-pack, verify-target-pack, validate-target-descriptor, scaffold-module.
 */
fun main(args: Array<String>) {
    if (args.isEmpty()) {
        System.err.println(
            "Usage:\n" +
                "  inspect [--export-md <file.md>] [--export-txt <file.txt>] <apk-apks-xapk-or-dir>\n" +
                "  inspect-target [--allow-unpinned-test-key] [--target-descriptor <file.target.json|file.aftarget>] [--export-md <file.md>] [--export-txt <file.txt>] <apk-apks-xapk-or-dir>\n" +
                "  build-afmod <moduleId> <name> <version> <versionCode> <targetPkg> <entryClass> <dexPath> <soPathOrDash> <cfgPathOrDash> <privKeyDer> <pubKeyDer> <outAfmod>\n" +
                "  build-afmod-v2 [--scopes <csv>] [--compat-versions <csv|any>] [--max-api <int>] [--add-entry <[targetApk::]destPath=localFile>] [--replace-entry <[targetApk::]destPath=localFile>] [--remove-entries <csv>] [--entry-ops-json <file.json>] <moduleId> <name> <version> <versionCode> <targetPkg> <entryClass> <dexPath> <soPathOrDash> <cfgPathOrDash> <luaDirOrDash> <assetsDirOrDash> <capsCsvOrDash> <privKeyDer> <pubKeyDer> <outAfmod>\n" +
                "  verify-afmod [--allow-unpinned-test-key] <afmodPath>\n" +
                "  patch-afmod [--allow-unpinned-test-key] [--bridge-so <path>] [--target-descriptor <file.target.json|file.aftarget>] <targetApkBundleOrDir> <bridgeDex> <outDir> <keystoreP12> <afmod1> [afmod2 ...]\n" +
                "  sign-target-pack <targetJson> <privKeyDer> <pubKeyDer> <outAftarget>\n" +
                "  verify-target-pack [--allow-unpinned-test-key] <aftargetPath>\n" +
                "  validate-target-descriptor <targetJson>\n" +
                "  scaffold-module <moduleId> <targetPkg> <outDir>"
        )
        exitProcess(1)
    }

    when (args[0]) {
        "inspect", "inspect-target" -> {
            var allowUnpinned = false
            var exportMdPath: String? = null
            var exportTxtPath: String? = null
            val registry = TargetRegistryStore(storeDir = null, includeBuiltins = true)
            val positional = mutableListOf<String>()
            var idx = 1
            while (idx < args.size) {
                when (args[idx]) {
                    "--allow-unpinned-test-key" -> allowUnpinned = true
                    "--target-descriptor" -> {
                        require(idx + 1 < args.size) { "--target-descriptor requires a file path" }
                        loadDescriptorOrPackIntoRegistry(File(args[++idx]), registry, allowUnpinned)
                    }
                    "--export-md" -> {
                        require(idx + 1 < args.size) { "--export-md requires an output file path" }
                        exportMdPath = args[++idx]
                    }
                    "--export-txt" -> {
                        require(idx + 1 < args.size) { "--export-txt requires an output file path" }
                        exportTxtPath = args[++idx]
                    }
                    else -> positional += args[idx]
                }
                idx++
            }
            val input = File(positional.first())
            val tmpExtract = Files.createTempDirectory("asa_cli_inspect_").toFile()
            try {
                val splitSet = SplitApkManager.resolveFromPath(input, tmpExtract)
                val report = ApkInspector.inspectSplitSet(splitSet)
                val signals = IntegritySignalScanner.scan(report)
                val eval = TargetEligibilityEvaluator.evaluate(
                    packageName = report.manifest.packageName,
                    targetVersionCode = report.manifest.versionCode,
                    targetAbis = report.allAbis,
                    descriptor = registry.findDescriptor(report.manifest.packageName),
                    detectedSignals = signals
                )
                println("Package: ${report.manifest.packageName}")
                println("Version: ${report.manifest.versionName} (${report.manifest.versionCode})")
                println("Splits: ${report.splits.size}")
                println("AppComponentFactory: ${report.manifest.appComponentFactory}")
                println("DeployedModules: ${report.deployedModuleIds}")
                println("SignedVerified: ${report.signing.verified} (v3=${report.signing.v3Scheme})")
                println("TargetStatus: ${eval.status.name} | CanPatch: ${eval.canPatch} | RuntimeTested: ${eval.runtimeTested}")
                println("PolicyDecision: ${eval.policy.decision.name}")
                println("AuthorizationStatus: ${eval.authorization.status.name} (basis=${eval.authorization.basis?.name ?: "NONE"})")
                println("TechnicalStatus: ${eval.technical.status.name} (runtimeTested=${eval.technical.runtimeTested})")
                println("PrimaryReason: ${eval.primaryReason}")
                println("ProtectionIndications: ${eval.protectionIndications.map { "${it.code}[${it.stage.name}]" }}")
                println("VerifiedBarriers: ${eval.verifiedBarriers.map { "${it.code}[${it.stage.name}]" }}")
                val appLabel = registry.findDescriptor(report.manifest.packageName)?.displayName
                    ?: report.manifest.packageName
                exportMdPath?.let { p ->
                    val out = File(p)
                    out.parentFile?.mkdirs()
                    out.writeText(
                        ApkInspectionReportExporter.format(
                            format = InspectionExportFormat.MARKDOWN,
                            displayName = appLabel,
                            report = report,
                            evaluation = eval
                        )
                    )
                    println("ExportedMarkdown: ${out.absolutePath}")
                }
                exportTxtPath?.let { p ->
                    val out = File(p)
                    out.parentFile?.mkdirs()
                    out.writeText(
                        ApkInspectionReportExporter.format(
                            format = InspectionExportFormat.TEXT,
                            displayName = appLabel,
                            report = report,
                            evaluation = eval
                        )
                    )
                    println("ExportedText: ${out.absolutePath}")
                }
            } finally {
                tmpExtract.deleteRecursively()
            }
        }

        "validate-target-descriptor" -> {
            require(args.size >= 2) { "Expected <targetJson>" }
            val desc = TargetRegistryStore.parseDescriptorJson(File(args[1]).readBytes())
            println(
                "TARGET_DESCRIPTOR_VALID pkg=${desc.packageName} name=${desc.displayName} " +
                    "basis=${desc.authorizationBasis} contract=${desc.hostContract} scopes=${desc.allowedScopes.map { it.name }}"
            )
        }

        "sign-target-pack" -> {
            require(args.size >= 5) { "Expected <targetJson> <privKeyDer> <pubKeyDer> <outAftarget>" }
            val rawJson = File(args[1]).readBytes()
            val priv = PublisherTrustStore.loadEd25519PrivateKey(File(args[2]).readBytes())
            val pub = File(args[3]).readBytes()
            val outFile = File(args[4])
            val packBytes = SignedTargetPack.buildSignedPack(rawJson, priv, pub)
            outFile.parentFile?.mkdirs()
            outFile.writeBytes(packBytes)
            println("AFTARGET_BUILT_OK file=${outFile.name} bytes=${packBytes.size} sha256=${ApkInspector.sha256Hex(outFile)}")
        }

        "verify-target-pack" -> {
            val allowUnpinned = args.contains("--allow-unpinned-test-key")
            val packPath = args.drop(1).first { !it.startsWith("--") }
            val verified = SignedTargetPack.parseAndVerify(
                packBytes = File(packPath).readBytes(),
                builtinTrustedFingerprints = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
                requireValidSignature = true
            )
            if (!allowUnpinned &&
                verified.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_BUILTIN &&
                verified.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_USER_PINNED
            ) {
                throw SecurityException(
                    "Untrusted .aftarget publisher ${verified.signatureReport.publisherKeySha256}. Pass --allow-unpinned-test-key for ephemeral dev keys."
                )
            }
            println(
                "AFTARGET_VERIFIED_OK pkg=${verified.descriptor.packageName} basis=${verified.descriptor.authorizationBasis} " +
                    "trust=${verified.signatureReport.trustLevel} pub=${verified.signatureReport.publisherKeySha256}"
            )
        }

        "scaffold-module" -> {
            require(args.size >= 4) { "Expected <moduleId> <targetPkg> <outDir>" }
            val moduleId = args[1]
            val targetPkg = args[2]
            val outDir = File(args[3])
            scaffoldStarterModule(moduleId, targetPkg, outDir)
            println("SCAFFOLD_MODULE_OK moduleId=$moduleId target=$targetPkg dir=${outDir.absolutePath}")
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
            var scopes = emptyList<String>()
            val addEntries = mutableListOf<ApkEntryMutation>()
            val replaceEntries = mutableListOf<ApkEntryMutation>()
            val removeSpecs = mutableListOf<ApkEntryRemoval>()
            var compatVersions: List<Long> = listOf(1L, 2L)
            var maxApi = 3
            val positional = mutableListOf<String>()
            var idx = 1
            while (idx < args.size) {
                when (args[idx]) {
                    "--scopes" -> {
                        require(idx + 1 < args.size) { "--scopes requires CSV value" }
                        scopes = args[++idx].split(',').map { it.trim() }.filter { it.isNotEmpty() }
                    }
                    "--add-entry" -> {
                        require(idx + 1 < args.size) { "--add-entry requires [targetApk::]destPath=localFile" }
                        addEntries += parseCliEntryMutation(args[++idx], ApkEntryOperation.ADD)
                    }
                    "--replace-entry" -> {
                        require(idx + 1 < args.size) { "--replace-entry requires [targetApk::]destPath=localFile" }
                        replaceEntries += parseCliEntryMutation(args[++idx], ApkEntryOperation.REPLACE)
                    }
                    "--remove-entries" -> {
                        require(idx + 1 < args.size) { "--remove-entries requires CSV of [targetApk::]destPath" }
                        args[++idx].split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { token ->
                            removeSpecs += parseCliRemovalSpec(token)
                        }
                    }
                    "--remove-entry" -> {
                        require(idx + 1 < args.size) { "--remove-entry requires [targetApk::]destPath" }
                        removeSpecs += parseCliRemovalSpec(args[++idx].trim())
                    }
                    "--entry-ops-json" -> {
                        require(idx + 1 < args.size) { "--entry-ops-json requires a JSON file path" }
                        val opsFile = File(args[++idx])
                        val loaded = parseEntryOpsJsonFile(opsFile)
                        addEntries += loaded.addEntries
                        replaceEntries += loaded.replaceEntries
                        removeSpecs += loaded.removeSpecs
                    }
                    "--compat-versions" -> {
                        require(idx + 1 < args.size) { "--compat-versions requires CSV or 'any'" }
                        val raw = args[++idx].trim()
                        compatVersions = if (raw.equals("any", ignoreCase = true) || raw == "*") {
                            emptyList()
                        } else {
                            raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }.map { it.toLong() }
                        }
                    }
                    "--max-api" -> {
                        require(idx + 1 < args.size) { "--max-api requires integer" }
                        maxApi = args[++idx].toInt()
                    }
                    else -> positional += args[idx]
                }
                idx++
            }
            require(positional.size >= 15) { "Expected 15 positional args for build-afmod-v2." }
            val moduleId = positional[0]
            val name = positional[1].replace("_", " ")
            val version = positional[2]
            val versionCode = positional[3].toInt()
            val targetPkg = positional[4]
            val entryClass = positional[5]
            val dexBytes = File(positional[6]).readBytes()
            val nativeLibs = if (positional[7] != "-" && File(positional[7]).exists()) {
                val f = File(positional[7])
                mapOf(f.name to f.readBytes())
            } else emptyMap()
            val cfgJson = if (positional[8] != "-" && File(positional[8]).exists()) File(positional[8]).readText() else null
            val luaScripts = readDirPayloads(positional[9])
            val assets = readDirPayloads(positional[10])
            val caps = if (positional[11] != "-" && positional[11].isNotBlank()) {
                positional[11].split(',').map { it.trim() }.filter { it.isNotEmpty() }
            } else emptyList()
            val privKey = PublisherTrustStore.loadEd25519PrivateKey(File(positional[12]).readBytes())
            val pubKeyDer = File(positional[13]).readBytes()
            val outAfmod = File(positional[14])

            val afmodBytes = AfmodBuilder.buildSignedAfmod(
                moduleId = moduleId,
                name = name,
                version = version,
                versionCode = versionCode,
                author = "Asa Forge Official",
                publisherId = "asaforge-official",
                description = "Official signed .afmod v2 module ($moduleId v$version).",
                targetPackage = targetPkg,
                compatibleVersionCodes = compatVersions,
                entryClass = entryClass,
                dexBytes = dexBytes,
                nativeLibsArm64 = nativeLibs,
                defaultConfigJson = cfgJson,
                luaScripts = luaScripts,
                moduleAssets = assets,
                addEntries = addEntries,
                replaceEntries = replaceEntries,
                removeEntrySpecs = removeSpecs,
                requestedCapabilities = caps,
                modificationScopes = scopes,
                minAsaApiVersion = 2,
                maxAsaApiVersion = maxApi,
                schemaVersion = 2,
                publisherPrivateKey = privKey,
                publisherPublicKeyDer = pubKeyDer
            )
            outAfmod.parentFile?.mkdirs()
            outAfmod.writeBytes(afmodBytes)
            println(
                "AFMOD_V2_BUILT_OK file=${outAfmod.name} lua=${luaScripts.size} assets=${assets.size} " +
                    "addEntries=${addEntries.size} replaceEntries=${replaceEntries.size} removeEntries=${removeSpecs.size} " +
                    "scopes=$scopes bytes=${afmodBytes.size} sha256=${ApkInspector.sha256Hex(outAfmod)}"
            )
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
            val addPart = if (parsed.manifest.addEntries.isNotEmpty()) {
                " addEntries=${parsed.manifest.addEntries.map { "${it.targetApk}::${it.destinationPath}" }}"
            } else ""
            val repPart = if (parsed.manifest.replaceEntries.isNotEmpty()) {
                " replaceEntries=${parsed.manifest.replaceEntries.map { "${it.targetApk}::${it.destinationPath}" }}"
            } else ""
            val remPart = if (parsed.manifest.removeEntries.isNotEmpty()) {
                " removeEntries=${parsed.manifest.removeEntries}"
            } else ""
            println(
                "AFMOD_VERIFIED_OK id=${parsed.manifest.moduleId} v=${parsed.manifest.version} " +
                    "schema=${parsed.manifest.schemaVersion} negotiatedApi=v${parsed.negotiatedApiVersion} " +
                    "scopes=${parsed.manifest.modificationScopes}$addPart$repPart$remPart trust=${parsed.signatureReport.trustLevel} pub=${parsed.signatureReport.publisherKeySha256}"
            )
        }

        "patch-afmod" -> {
            var allowUnpinned = false
            var bridgeSoPath: String? = null
            val descriptorFiles = mutableListOf<File>()
            val positional = mutableListOf<String>()
            var idx = 1
            while (idx < args.size) {
                when (args[idx]) {
                    "--allow-unpinned-test-key" -> allowUnpinned = true
                    "--bridge-so" -> {
                        require(idx + 1 < args.size) { "--bridge-so requires a path" }
                        bridgeSoPath = args[++idx]
                    }
                    "--target-descriptor" -> {
                        require(idx + 1 < args.size) { "--target-descriptor requires a file path" }
                        descriptorFiles += File(args[++idx])
                    }
                    else -> positional += args[idx]
                }
                idx++
            }
            require(positional.size >= 5) {
                "Expected target, bridgeDex, outDir, keystore, and >=1 .afmod file."
            }
            val registry = TargetRegistryStore(storeDir = null, includeBuiltins = true)
            for (df in descriptorFiles) {
                loadDescriptorOrPackIntoRegistry(df, registry, allowUnpinned)
            }

            val input = File(positional[0])
            val tmpExtract = Files.createTempDirectory("asa_cli_extract_").toFile()
            try {
                val splitSet = SplitApkManager.resolveFromPath(input, tmpExtract)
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
                    bridgeNativeLibsArm64 = bridgeNativeLibs,
                    targetRegistry = registry
                )
                stagingDir.deleteRecursively()

                println("AFMOD_PATCH_SUCCESS package=${result.packageName}")
                println("TargetApks: ${result.targetApkNames}")
                println("BridgeDex: ${result.bridgeDexName} | ModuleDexes: ${result.moduleDexById}")
                println("NativeLibs: ${result.injectedNativeLibs}")
                if (result.addedEntries.isNotEmpty()) {
                    println("AddedEntries: ${result.addedEntries.map { "${it.targetApk}::${it.destinationPath}" }}")
                }
                if (result.replacedEntries.isNotEmpty()) {
                    println("ReplacedEntries: ${result.replacedEntries.map { "${it.targetApk}::${it.destinationPath}" }}")
                }
                if (result.removedEntries.isNotEmpty()) {
                    println("RemovedEntries: ${result.removedEntries}")
                }
                println("ApkVerifierOK: ${result.verifiedByApkVerifier}")
                println("IntegrityHashOK: ${result.payloadHashVerification?.allMatched ?: false} (${result.payloadHashVerification?.matchedCount ?: 0}/${result.payloadHashVerification?.totalChecked ?: 0})")
                require(result.verifiedByApkVerifier) { "Signed APK failed ApkVerifier!" }
                require(result.payloadHashVerification?.allMatched == true) { "Patched payload SHA-256 verification failed!" }
            } finally {
                tmpExtract.deleteRecursively()
            }
        }

        else -> {
            System.err.println("Unknown command: ${args[0]}")
            exitProcess(2)
        }
    }
}

private fun loadDescriptorOrPackIntoRegistry(file: File, registry: TargetRegistryStore, allowUnpinned: Boolean) {
    val bytes = file.readBytes()
    if (SignedTargetPack.isZipContainer(bytes)) {
        val verified = SignedTargetPack.parseAndVerify(
            packBytes = bytes,
            builtinTrustedFingerprints = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
            requireValidSignature = true
        )
        if (!allowUnpinned &&
            verified.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_BUILTIN &&
            verified.signatureReport.trustLevel != PublisherTrustLevel.TRUSTED_USER_PINNED
        ) {
            throw SecurityException(
                "Untrusted .aftarget publisher ${verified.signatureReport.publisherKeySha256}."
            )
        }
        registry.registerDescriptor(verified.descriptor)
    } else {
        registry.importDescriptorJson(bytes)
    }
}

private fun scaffoldStarterModule(moduleId: String, targetPkg: String, outDir: File) {
    val pkgPath = moduleId.replace('.', '/')
    val srcDir = File(outDir, "src/main/java/$pkgPath").apply { mkdirs() }
    val assetsDir = File(outDir, "afmod_assets").apply { mkdirs() }
    File(outDir, "build.gradle.kts").writeText(
        """
        plugins { id("com.android.application") }
        android {
            namespace = "$moduleId"
            compileSdk = 36
            defaultConfig { applicationId = "$moduleId"; minSdk = 28; targetSdk = 36; versionCode = 1; versionName = "1.0.0" }
            compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
        }
        dependencies { compileOnly(project(":asa-bridge-sdk")) }
        """.trimIndent() + "\n"
    )
    File(outDir, "src/main/AndroidManifest.xml").writeText(
        """<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:label="$moduleId" /></manifest>""" + "\n"
    )
    File(srcDir, "StarterModuleEntry.java").writeText(
        """
        package $moduleId;

        import com.asaforge.bridge.sdk.AsaBridgeContext;
        import com.asaforge.bridge.sdk.AsaModuleEntry;
        import java.nio.charset.StandardCharsets;

        public class StarterModuleEntry implements AsaModuleEntry {
            @Override
            public void onModuleInit(AsaBridgeContext context) {
                byte[] schema = context.readModuleAsset("overlay_schema.json");
                if (schema != null) {
                    context.registerDeclarativeOverlay(new String(schema, StandardCharsets.UTF_8));
                }
                context.logInfo("StarterModuleEntry initialized for $targetPkg (api=v" + context.getAsaApiVersion() + ")");
            }

            @Override
            public String getDiagnosticSummary() {
                return "starter=$moduleId target=$targetPkg";
            }
        }
        """.trimIndent() + "\n"
    )
    File(assetsDir, "overlay_schema.json").writeText(
        """{"schemaVersion":1,"title":"Starter","sections":[{"id":"main","title":"Settings","controls":[{"type":"toggle","id":"enabled","label":"Enable Enhancement","default":true}]}]}""" + "\n"
    )
    File(outDir, "README.md").writeText("# $moduleId\n\nStarter Asa Forge `.afmod` module targeting `$targetPkg`.\n")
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

private data class CliEntryOpsBundle(
    val addEntries: List<ApkEntryMutation>,
    val replaceEntries: List<ApkEntryMutation>,
    val removeSpecs: List<ApkEntryRemoval>
)

private fun parseCliEntryMutation(spec: String, op: ApkEntryOperation): ApkEntryMutation {
    val eqIdx = spec.indexOf('=')
    require(eqIdx > 0 && eqIdx < spec.length - 1) {
        "Expected <[targetApk::]destinationPath=localFilePath> for ${op.name}, got '$spec'."
    }
    val lhs = spec.substring(0, eqIdx).trim()
    val srcPath = spec.substring(eqIdx + 1).trim()
    val srcFile = File(srcPath)
    require(srcFile.exists() && srcFile.isFile) {
        "Source payload file not found for ${op.name}: '${srcFile.absolutePath}'"
    }
    val sepIdx = lhs.indexOf("::")
    val targetApk: String
    val destPath: String
    if (sepIdx > 0) {
        targetApk = lhs.substring(0, sepIdx).trim()
        destPath = lhs.substring(sepIdx + 2).trim()
    } else {
        targetApk = ApkEntryMutation.DEFAULT_TARGET_APK
        destPath = lhs
    }
    val bytes = srcFile.readBytes()
    return ApkEntryMutation(
        operation = op,
        targetApk = targetApk,
        destinationPath = destPath,
        payloadBytes = bytes,
        sha256 = Sha256Util.hex(bytes)
    )
}

private fun parseCliRemovalSpec(token: String): ApkEntryRemoval {
    val sepIdx = token.indexOf("::")
    return if (sepIdx > 0) {
        ApkEntryRemoval(
            targetApk = token.substring(0, sepIdx).trim(),
            destinationPath = token.substring(sepIdx + 2).trim()
        )
    } else {
        ApkEntryRemoval(targetApk = null, destinationPath = token.trim())
    }
}

@Suppress("UNCHECKED_CAST")
private fun parseEntryOpsJsonFile(opsFile: File): CliEntryOpsBundle {
    require(opsFile.exists() && opsFile.isFile) { "Entry ops JSON not found: ${opsFile.absolutePath}" }
    val baseDir = opsFile.canonicalFile.parentFile ?: File(".")
    val root = StrictJsonParser.parseObject(opsFile.readBytes())

    fun loadMutations(key: String, op: ApkEntryOperation): List<ApkEntryMutation> {
        val raw = root[key] as? List<*> ?: return emptyList()
        return raw.map { item ->
            val obj = item as? Map<String, Any?>
                ?: throw IllegalArgumentException("Expected object inside '$key' in ${opsFile.name}")
            val targetApk = (obj["targetApk"] as? String)?.trim()?.ifEmpty { null }
                ?: ApkEntryMutation.DEFAULT_TARGET_APK
            val destPath = (obj["destinationPath"] as? String)
                ?: (obj["path"] as? String)
                ?: throw IllegalArgumentException("Missing 'destinationPath' in '$key'")
            val sourcePath = (obj["sourceFile"] as? String)
                ?: (obj["source"] as? String)
                ?: throw IllegalArgumentException("Missing 'sourceFile' in '$key' for '$destPath'")
            val srcFile = File(sourcePath).let { if (it.isAbsolute) it else File(baseDir, sourcePath) }
            require(srcFile.exists() && srcFile.isFile) {
                "Source file '${srcFile.absolutePath}' missing for $key '$destPath'"
            }
            val bytes = srcFile.readBytes()
            ApkEntryMutation(
                operation = op,
                targetApk = targetApk,
                destinationPath = destPath,
                payloadBytes = bytes,
                sha256 = Sha256Util.hex(bytes),
                storeUncompressed = obj["storeUncompressed"] as? Boolean
            )
        }
    }

    val adds = loadMutations("addEntries", ApkEntryOperation.ADD)
    val replaces = loadMutations("replaceEntries", ApkEntryOperation.REPLACE)
    val removes = (root["removeEntries"] as? List<*>)?.map { item ->
        when (item) {
            is String -> parseCliRemovalSpec(item)
            is Map<*, *> -> {
                val obj = item as Map<String, Any?>
                val tApk = (obj["targetApk"] as? String)?.trim()?.ifEmpty { null }
                val dest = (obj["destinationPath"] as? String)
                    ?: (obj["path"] as? String)
                    ?: throw IllegalArgumentException("Missing 'destinationPath' in removeEntries object")
                ApkEntryRemoval(targetApk = tApk, destinationPath = dest)
            }
            else -> throw IllegalArgumentException("Invalid removeEntries item in ${opsFile.name}")
        }
    } ?: emptyList()

    return CliEntryOpsBundle(adds, replaces, removes)
}
