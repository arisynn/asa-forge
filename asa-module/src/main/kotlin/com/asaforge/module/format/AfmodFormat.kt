/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.format

import com.asaforge.guard.security.Elf16KbValidator
import com.asaforge.guard.security.SafeZipGuard
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonParser
import com.asaforge.guard.trust.AfmodSignatureVerifier
import com.asaforge.guard.trust.PublisherTrustLevel
import com.asaforge.guard.trust.SignatureVerificationReport
import com.asaforge.module.model.AsaModulePayload
import com.asaforge.module.model.ModuleDependency
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AfmodFormatException(message: String) : IllegalArgumentException(message)

data class AfmodPayloadEntry(
    val path: String,
    val type: String, // DEX, NATIVE_LIB, CONFIG, ASSET
    val size: Long,
    val sha256: String,
    val abi: String? = null
)

data class AfmodManifest(
    val schemaVersion: Int,
    val moduleId: String,
    val name: String,
    val version: String,
    val versionCode: Int,
    val author: String,
    val publisherId: String,
    val description: String,
    val minAsaApiVersion: Int,
    val maxAsaApiVersion: Int?,
    val targetPackage: String,
    val compatibleVersionCodes: List<Long>,
    val supportedAbis: List<String>,
    val entryClass: String,
    val nativeLibraries: List<String>,
    val dependencies: List<ModuleDependency>,
    val payloads: List<AfmodPayloadEntry>
)

data class ParsedAfmod(
    val manifest: AfmodManifest,
    val rawManifestBytes: ByteArray,
    val signatureReport: SignatureVerificationReport,
    val modulePayload: AsaModulePayload,
    val archiveSha256: String
)

/**
 * Builds canonical, Ed25519-signed .afmod ZIP containers.
 * Single canonical byte rule: Ed25519 signs the exact raw UTF-8 bytes of manifest.json stored in the ZIP.
 */
object AfmodBuilder {

    fun buildSignedAfmod(
        moduleId: String,
        name: String,
        version: String,
        versionCode: Int,
        author: String,
        publisherId: String,
        description: String,
        targetPackage: String,
        compatibleVersionCodes: List<Long>,
        entryClass: String,
        dexBytes: ByteArray,
        nativeLibsArm64: Map<String, ByteArray> = emptyMap(),
        defaultConfigJson: String? = null,
        dependencies: List<ModuleDependency> = emptyList(),
        minAsaApiVersion: Int = 1,
        maxAsaApiVersion: Int = 1,
        publisherPrivateKey: PrivateKey,
        publisherPublicKeyDer: ByteArray
    ): ByteArray {
        val payloadEntries = mutableListOf<AfmodPayloadEntry>()
        val zipPayloads = linkedMapOf<String, ByteArray>()

        // 1. DEX
        val dexPath = "dex/module.dex"
        zipPayloads[dexPath] = dexBytes
        payloadEntries += AfmodPayloadEntry(
            path = dexPath,
            type = "DEX",
            size = dexBytes.size.toLong(),
            sha256 = Sha256Util.hex(dexBytes)
        )

        // 2. Native ARM64 libs (16 KB validated)
        val libNames = mutableListOf<String>()
        for ((fileName, elfBytes) in nativeLibsArm64.toSortedMap()) {
            val elf = Elf16KbValidator.validate(elfBytes)
            require(elf.validArm64 && elf.aligned16Kb) {
                "Refusing to pack non-16KB ARM64 native library '$fileName': ${elf.error}"
            }
            val path = "lib/arm64-v8a/$fileName"
            zipPayloads[path] = elfBytes
            payloadEntries += AfmodPayloadEntry(
                path = path,
                type = "NATIVE_LIB",
                size = elfBytes.size.toLong(),
                sha256 = Sha256Util.hex(elfBytes),
                abi = "arm64-v8a"
            )
            libNames += fileName.removePrefix("lib").removeSuffix(".so")
        }

        // 3. Optional config
        if (defaultConfigJson != null) {
            val cfgBytes = defaultConfigJson.toByteArray(StandardCharsets.UTF_8)
            val cfgPath = "config/defaults.json"
            zipPayloads[cfgPath] = cfgBytes
            payloadEntries += AfmodPayloadEntry(
                path = cfgPath,
                type = "CONFIG",
                size = cfgBytes.size.toLong(),
                sha256 = Sha256Util.hex(cfgBytes)
            )
        }

        val manifestJsonStr = serializeManifest(
            moduleId = moduleId,
            name = name,
            version = version,
            versionCode = versionCode,
            author = author,
            publisherId = publisherId,
            description = description,
            minAsaApiVersion = minAsaApiVersion,
            maxAsaApiVersion = maxAsaApiVersion,
            targetPackage = targetPackage,
            compatibleVersionCodes = compatibleVersionCodes,
            entryClass = entryClass,
            nativeLibBaseNames = libNames,
            dependencies = dependencies,
            payloads = payloadEntries
        )
        val rawManifestBytes = manifestJsonStr.toByteArray(StandardCharsets.UTF_8)
        val sigBase64Bytes = AfmodSignatureVerifier.signRawManifestBytes(rawManifestBytes, publisherPrivateKey)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            fun put(path: String, bytes: ByteArray) {
                val e = ZipEntry(path).apply { time = 0L }
                zos.putNextEntry(e)
                zos.write(bytes)
                zos.closeEntry()
            }
            put("manifest.json", rawManifestBytes)
            put("META-INF/ASA_SIGNATURE.sig", sigBase64Bytes)
            put("META-INF/PUBLISHER.pub", publisherPublicKeyDer)
            for ((path, bytes) in zipPayloads) {
                put(path, bytes)
            }
        }
        return baos.toByteArray()
    }

    private fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")

    private fun serializeManifest(
        moduleId: String,
        name: String,
        version: String,
        versionCode: Int,
        author: String,
        publisherId: String,
        description: String,
        minAsaApiVersion: Int,
        maxAsaApiVersion: Int,
        targetPackage: String,
        compatibleVersionCodes: List<Long>,
        entryClass: String,
        nativeLibBaseNames: List<String>,
        dependencies: List<ModuleDependency>,
        payloads: List<AfmodPayloadEntry>
    ): String {
        val compatArr = compatibleVersionCodes.joinToString(",")
        val libsArr = nativeLibBaseNames.joinToString(",") { "\"${esc(it)}\"" }
        val depsArr = dependencies.joinToString(",\n") { d ->
            """    {"moduleId":"${esc(d.moduleId)}","minVersionCode":${d.minVersionCode},"optional":${d.optional}}"""
        }
        val payloadsArr = payloads.joinToString(",\n") { p ->
            val abiField = if (p.abi != null) ""","abi":"${esc(p.abi)}"""" else ""
            """    {"path":"${esc(p.path)}","type":"${esc(p.type)}","size":${p.size},"sha256":"${esc(p.sha256)}"$abiField}"""
        }
        return """{
  "schemaVersion": 1,
  "moduleId": "${esc(moduleId)}",
  "name": "${esc(name)}",
  "version": "${esc(version)}",
  "versionCode": $versionCode,
  "author": "${esc(author)}",
  "publisherId": "${esc(publisherId)}",
  "description": "${esc(description)}",
  "minAsaApiVersion": $minAsaApiVersion,
  "maxAsaApiVersion": $maxAsaApiVersion,
  "target": {
    "packageName": "${esc(targetPackage)}",
    "compatibleVersionCodes": [$compatArr]
  },
  "supportedAbis": ["arm64-v8a"],
  "entrypoint": {
    "moduleClass": "${esc(entryClass)}",
    "nativeLibraries": [$libsArr]
  },
  "dependencies": [
$depsArr
  ],
  "payloads": [
$payloadsArr
  ]
}
"""
    }
}

/**
 * Hardened .afmod container parser & verifier.
 * - Never executes DEX or native code inside the launcher process.
 * - Rejects ZipSlip, ZipBomb, duplicate ZIP entries, duplicate JSON keys, unlisted files,
 *   tampered SHA-256 payloads, non-16KB ELF libs, and invalid Ed25519 signatures.
 */
object AfmodParser {
    const val CURRENT_ASA_API_VERSION = 1
    private val ALLOWED_ZIP_PREFIXES = setOf(
        "manifest.json",
        "META-INF/",
        "dex/",
        "lib/arm64-v8a/",
        "assets/",
        "config/"
    )

    fun parseAndVerify(
        afmodBytes: ByteArray,
        builtinTrustedFingerprints: Set<String>,
        userPinnedFingerprints: Set<String> = emptySet(),
        requireValidSignature: Boolean = true
    ): ParsedAfmod {
        val archiveSha = Sha256Util.hex(afmodBytes)
        val entries = SafeZipGuard.readValidatedEntries(
            input = ByteArrayInputStream(afmodBytes),
            allowedPrefixes = ALLOWED_ZIP_PREFIXES
        )

        val rawManifest = entries["manifest.json"]
            ?: throw AfmodFormatException("Missing required manifest.json in .afmod.")
        val rawSig = entries["META-INF/ASA_SIGNATURE.sig"]
            ?: throw AfmodFormatException("Missing required META-INF/ASA_SIGNATURE.sig in .afmod.")
        val rawPub = entries["META-INF/PUBLISHER.pub"]
            ?: throw AfmodFormatException("Missing required META-INF/PUBLISHER.pub in .afmod.")

        // 1. Verify Ed25519 signature over EXACT raw manifest.json bytes BEFORE trusting parsed content
        val sigReport = AfmodSignatureVerifier.verifyRawManifestBytes(
            rawManifestBytes = rawManifest,
            signatureBase64Bytes = rawSig,
            publicKeyEncoded = rawPub,
            builtinTrustedFingerprints = builtinTrustedFingerprints,
            userPinnedFingerprints = userPinnedFingerprints
        )
        if (requireValidSignature && !sigReport.signatureValid) {
            throw AfmodFormatException("Invalid .afmod Ed25519 signature: ${sigReport.error}")
        }

        // 2. Parse manifest.json via StrictJsonParser (rejects duplicate keys at any depth!)
        val root = StrictJsonParser.parseObject(rawManifest)
        val manifest = parseManifestObject(root)

        if (manifest.minAsaApiVersion > CURRENT_ASA_API_VERSION) {
            throw AfmodFormatException(
                "Module requires Asa API v${manifest.minAsaApiVersion}, launcher supports v$CURRENT_ASA_API_VERSION."
            )
        }

        // 3. Enforce 100% payload completeness (every ZIP payload listed & every listed payload matches size + SHA-256)
        val metaKeys = setOf("manifest.json", "META-INF/ASA_SIGNATURE.sig", "META-INF/PUBLISHER.pub")
        val actualPayloadPaths = entries.keys.filter { it !in metaKeys }.toSet()
        val declaredPaths = manifest.payloads.map { it.path }.toSet()

        val unlisted = actualPayloadPaths - declaredPaths
        if (unlisted.isNotEmpty()) {
            throw AfmodFormatException("Unlisted payload entries found in .afmod: $unlisted")
        }
        val missing = declaredPaths - actualPayloadPaths
        if (missing.isNotEmpty()) {
            throw AfmodFormatException("Declared payload entries missing from .afmod: $missing")
        }

        var dexBytes: ByteArray? = null
        val nativeLibs = linkedMapOf<String, ByteArray>()
        var defaultConfig: String? = null

        for (p in manifest.payloads) {
            val bytes = entries[p.path]
                ?: throw AfmodFormatException("Missing payload '${p.path}'.")
            if (bytes.size.toLong() != p.size) {
                throw AfmodFormatException(
                    "Payload size mismatch on '${p.path}': expected ${p.size}, got ${bytes.size}."
                )
            }
            val actualSha = Sha256Util.hex(bytes)
            if (!actualSha.equals(p.sha256, ignoreCase = true)) {
                throw AfmodFormatException(
                    "Payload SHA-256 mismatch (tampering detected) on '${p.path}': expected ${p.sha256}, got $actualSha."
                )
            }

            when (p.type) {
                "DEX" -> {
                    validateDexMagic(bytes, p.path)
                    dexBytes = bytes
                }
                "NATIVE_LIB" -> {
                    val elf = Elf16KbValidator.validate(bytes)
                    if (!elf.validArm64 || !elf.aligned16Kb) {
                        throw AfmodFormatException("Native lib '${p.path}' failed ARM64 16KB check: ${elf.error}")
                    }
                    val libFileName = p.path.substringAfterLast('/')
                    nativeLibs[libFileName] = bytes
                }
                "CONFIG" -> {
                    // Validate config JSON via StrictJsonParser too
                    StrictJsonParser.parseObject(bytes)
                    defaultConfig = String(bytes, StandardCharsets.UTF_8)
                }
            }
        }

        val finalDex = dexBytes ?: throw AfmodFormatException("Module '${manifest.moduleId}' has no DEX payload.")

        val payload = AsaModulePayload(
            moduleId = manifest.moduleId,
            name = manifest.name,
            version = manifest.version,
            versionCode = manifest.versionCode,
            targetPackage = manifest.targetPackage,
            minAsaApiVersion = manifest.minAsaApiVersion,
            entryClassName = manifest.entryClass,
            dexBytes = finalDex,
            nativeLibsArm64 = nativeLibs,
            defaultConfigJson = defaultConfig,
            dependencies = manifest.dependencies
        )

        return ParsedAfmod(
            manifest = manifest,
            rawManifestBytes = rawManifest,
            signatureReport = sigReport,
            modulePayload = payload,
            archiveSha256 = archiveSha
        )
    }

    private fun validateDexMagic(bytes: ByteArray, path: String) {
        if (bytes.size < 8 ||
            bytes[0] != 'd'.code.toByte() ||
            bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() ||
            bytes[3] != '\n'.code.toByte() ||
            bytes[7] != 0.toByte()
        ) {
            throw AfmodFormatException("Invalid DEX magic header in '$path'.")
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun parseManifestObject(root: Map<String, Any?>): AfmodManifest {
        fun reqStr(m: Map<String, Any?>, key: String): String =
            (m[key] as? String)?.takeIf { it.isNotBlank() }
                ?: throw AfmodFormatException("Missing or blank string '$key' in manifest.json.")

        fun reqInt(m: Map<String, Any?>, key: String): Int =
            (m[key] as? Number)?.toInt()
                ?: throw AfmodFormatException("Missing integer '$key' in manifest.json.")

        val schemaVersion = reqInt(root, "schemaVersion")
        if (schemaVersion != 1) throw AfmodFormatException("Unsupported schemaVersion: $schemaVersion")

        val targetObj = root["target"] as? Map<String, Any?>
            ?: throw AfmodFormatException("Missing 'target' object in manifest.json.")
        val compatCodes = (targetObj["compatibleVersionCodes"] as? List<*>)
            ?.mapNotNull { (it as? Number)?.toLong() }
            ?: emptyList()

        val entryObj = root["entrypoint"] as? Map<String, Any?>
            ?: throw AfmodFormatException("Missing 'entrypoint' object in manifest.json.")
        val nativeLibs = (entryObj["nativeLibraries"] as? List<*>)
            ?.mapNotNull { it as? String }
            ?: emptyList()
        val abis = (root["supportedAbis"] as? List<*>)
            ?.mapNotNull { it as? String }
            ?: listOf("arm64-v8a")

        val deps = (root["dependencies"] as? List<*>)?.map { item ->
            val dm = item as? Map<String, Any?> ?: throw AfmodFormatException("Invalid dependency object.")
            ModuleDependency(
                moduleId = reqStr(dm, "moduleId"),
                minVersionCode = (dm["minVersionCode"] as? Number)?.toInt() ?: 1,
                optional = (dm["optional"] as? Boolean) ?: false
            )
        } ?: emptyList()

        val payloads = (root["payloads"] as? List<*>)?.map { item ->
            val pm = item as? Map<String, Any?> ?: throw AfmodFormatException("Invalid payload object.")
            AfmodPayloadEntry(
                path = reqStr(pm, "path"),
                type = reqStr(pm, "type"),
                size = (pm["size"] as? Number)?.toLong()
                    ?: throw AfmodFormatException("Missing payload size."),
                sha256 = reqStr(pm, "sha256"),
                abi = pm["abi"] as? String
            )
        } ?: throw AfmodFormatException("Missing 'payloads' array in manifest.json.")

        return AfmodManifest(
            schemaVersion = schemaVersion,
            moduleId = reqStr(root, "moduleId"),
            name = reqStr(root, "name"),
            version = reqStr(root, "version"),
            versionCode = reqInt(root, "versionCode"),
            author = reqStr(root, "author"),
            publisherId = (root["publisherId"] as? String) ?: "unknown",
            description = (root["description"] as? String) ?: "",
            minAsaApiVersion = reqInt(root, "minAsaApiVersion"),
            maxAsaApiVersion = (root["maxAsaApiVersion"] as? Number)?.toInt(),
            targetPackage = reqStr(targetObj, "packageName"),
            compatibleVersionCodes = compatCodes,
            supportedAbis = abis,
            entryClass = reqStr(entryObj, "moduleClass"),
            nativeLibraries = nativeLibs,
            dependencies = deps,
            payloads = payloads
        )
    }
}
