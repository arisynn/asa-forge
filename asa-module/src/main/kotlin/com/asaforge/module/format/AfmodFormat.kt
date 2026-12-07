/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.module.format

import com.asaforge.guard.policy.ScopePolicy
import com.asaforge.guard.security.Elf16KbValidator
import com.asaforge.guard.security.SafeZipGuard
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.StrictJsonParser
import com.asaforge.guard.trust.AfmodSignatureVerifier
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

/**
 * Validates APK entry paths declared in .afmod manifest.json "removeEntries".
 *
 * Security & structural safety policy:
 * - Only exact non-code asset/raw file paths under `assets/` or `res/raw/` are allowed.
 * - Native libraries (`lib/`), DEX bytecode (`classes*.dex`), `AndroidManifest.xml`,
 *   `resources.arsc`, `META-INF/`, `assets/asaforge/`, and `assets/dexopt/` can NEVER be removed.
 * - Rejects path traversal, leading/trailing slashes, backslashes, wildcards, duplicates, or >100 entries.
 */
object AfmodRemoveEntryPolicy {
    const val MAX_REMOVE_ENTRIES = 100

    private val ALLOWED_PREFIXES = listOf("assets/", "res/raw/")
    private val PROTECTED_PREFIXES = listOf("assets/asaforge/", "assets/dexopt/")

    fun validateAll(entries: List<String>): List<String> {
        if (entries.isEmpty()) return emptyList()
        if (entries.size > MAX_REMOVE_ENTRIES) {
            throw AfmodFormatException(
                "Too many removeEntries (${entries.size}); maximum allowed per module is $MAX_REMOVE_ENTRIES."
            )
        }
        val normalized = LinkedHashSet<String>(entries.size)
        for (raw in entries) {
            val path = validateSingle(raw)
            if (!normalized.add(path)) {
                throw AfmodFormatException("Duplicate entry in removeEntries: '$path'.")
            }
        }
        return normalized.toList()
    }

    fun validateSingle(rawPath: String): String {
        val path = rawPath.trim()
        if (path.isEmpty()) {
            throw AfmodFormatException("Blank path in removeEntries is not allowed.")
        }
        if (path.startsWith("/") || path.endsWith("/") || path.contains('\\') || path.contains("..")) {
            throw AfmodFormatException("Invalid or unsafe path in removeEntries: '$rawPath'.")
        }
        if (path.any { it == '*' || it == '?' || it.code < 0x20 }) {
            throw AfmodFormatException("Wildcards or control characters are forbidden in removeEntries: '$rawPath'.")
        }
        val lower = path.lowercase()
        if (ALLOWED_PREFIXES.none { lower.startsWith(it) }) {
            throw AfmodFormatException(
                "Forbidden removeEntries path '$path': only exact asset/raw paths under 'assets/' or 'res/raw/' are permitted " +
                    "(code, native libraries, manifest, and signature entries cannot be removed)."
            )
        }
        if (PROTECTED_PREFIXES.any { lower.startsWith(it) }) {
            throw AfmodFormatException(
                "Protected runtime path cannot be removed in removeEntries: '$path'."
            )
        }
        return path
    }
}

/**
 * Semantic API range negotiation supporting backward compatibility with API v1 modules
 * (which declare min=1, max=1) while enabling API v2 modules and rejecting invalid/out-of-range bounds.
 */
object AfmodApiNegotiator {
    const val MIN_SUPPORTED_ASA_API = 1
    const val MAX_SUPPORTED_ASA_API = 3

    fun negotiate(
        minModuleApi: Int,
        maxModuleApi: Int?,
        supportedMin: Int = MIN_SUPPORTED_ASA_API,
        supportedMax: Int = MAX_SUPPORTED_ASA_API
    ): Int {
        if (minModuleApi < 1) {
            throw AfmodFormatException("Invalid minAsaApiVersion: $minModuleApi (must be >= 1).")
        }
        if (maxModuleApi != null && maxModuleApi < minModuleApi) {
            throw AfmodFormatException(
                "Invalid API range: maxAsaApiVersion ($maxModuleApi) < minAsaApiVersion ($minModuleApi)."
            )
        }
        val effectiveMax = maxModuleApi ?: Int.MAX_VALUE
        val low = maxOf(minModuleApi, supportedMin)
        val high = minOf(effectiveMax, supportedMax)
        if (low > high) {
            val maxStr = maxModuleApi?.toString() ?: "unbounded"
            throw AfmodFormatException(
                "Incompatible Asa API range: module declares [$minModuleApi..$maxStr], " +
                    "runtime supports [$supportedMin..$supportedMax]."
            )
        }
        return high
    }
}

data class AfmodPayloadEntry(
    val path: String,
    val type: String, // DEX, NATIVE_LIB, CONFIG, LUA, ASSET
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
    val requestedCapabilities: List<String>,
    val modificationScopes: List<String> = emptyList(),
    val removeEntries: List<String> = emptyList(),
    val dependencies: List<ModuleDependency>,
    val payloads: List<AfmodPayloadEntry>
)

data class ParsedAfmod(
    val manifest: AfmodManifest,
    val rawManifestBytes: ByteArray,
    val signatureReport: SignatureVerificationReport,
    val modulePayload: AsaModulePayload,
    val negotiatedApiVersion: Int,
    val archiveSha256: String
)

/**
 * Builds canonical, Ed25519-signed .afmod ZIP containers (schema v1 & v2).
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
        luaScripts: Map<String, ByteArray> = emptyMap(),
        moduleAssets: Map<String, ByteArray> = emptyMap(),
        removeEntries: List<String> = emptyList(),
        requestedCapabilities: List<String> = emptyList(),
        modificationScopes: List<String> = emptyList(),
        dependencies: List<ModuleDependency> = emptyList(),
        minAsaApiVersion: Int = if (luaScripts.isNotEmpty() || moduleAssets.isNotEmpty() || removeEntries.isNotEmpty() || requestedCapabilities.isNotEmpty()) 2 else 1,
        maxAsaApiVersion: Int = minAsaApiVersion,
        schemaVersion: Int = if (luaScripts.isNotEmpty() || moduleAssets.isNotEmpty() || removeEntries.isNotEmpty() || requestedCapabilities.isNotEmpty() || minAsaApiVersion >= 2) 2 else 1,
        supportedAbis: List<String> = listOf("arm64-v8a"),
        publisherPrivateKey: PrivateKey,
        publisherPublicKeyDer: ByteArray
    ): ByteArray {
        require(minAsaApiVersion >= 1) { "minAsaApiVersion must be >= 1" }
        require(maxAsaApiVersion >= minAsaApiVersion) { "maxAsaApiVersion must be >= minAsaApiVersion" }
        require(schemaVersion in 1..2) { "schemaVersion must be 1 or 2" }
        ScopePolicy.validateDeclaredScopes(modificationScopes)
        val validatedRemovals = AfmodRemoveEntryPolicy.validateAll(removeEntries)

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

        // 4. Optional Lua 5.4 scripts (schema v2 / API v2)
        for ((relPath, scriptBytes) in luaScripts.toSortedMap()) {
            val cleanRel = sanitizeRelativePath(relPath, "lua")
            val fullPath = "lua/$cleanRel"
            zipPayloads[fullPath] = scriptBytes
            payloadEntries += AfmodPayloadEntry(
                path = fullPath,
                type = "LUA",
                size = scriptBytes.size.toLong(),
                sha256 = Sha256Util.hex(scriptBytes)
            )
        }

        // 5. Optional module assets (schema v2 / API v2)
        for ((relPath, assetBytes) in moduleAssets.toSortedMap()) {
            val cleanRel = sanitizeRelativePath(relPath, "assets")
            val fullPath = "assets/$cleanRel"
            zipPayloads[fullPath] = assetBytes
            payloadEntries += AfmodPayloadEntry(
                path = fullPath,
                type = "ASSET",
                size = assetBytes.size.toLong(),
                sha256 = Sha256Util.hex(assetBytes)
            )
        }

        val manifestJsonStr = serializeManifest(
            schemaVersion = schemaVersion,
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
            supportedAbis = supportedAbis,
            entryClass = entryClass,
            nativeLibBaseNames = libNames,
            requestedCapabilities = requestedCapabilities,
            modificationScopes = modificationScopes,
            removeEntries = validatedRemovals,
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

    private fun sanitizeRelativePath(path: String, kind: String): String {
        val trimmed = path.trimStart('/')
        require(trimmed.isNotEmpty() && !trimmed.contains("..") && !trimmed.contains('\\')) {
            "Invalid relative $kind path: '$path'"
        }
        return trimmed
    }

    private fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")

    private fun serializeManifest(
        schemaVersion: Int,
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
        supportedAbis: List<String>,
        entryClass: String,
        nativeLibBaseNames: List<String>,
        requestedCapabilities: List<String>,
        modificationScopes: List<String>,
        removeEntries: List<String>,
        dependencies: List<ModuleDependency>,
        payloads: List<AfmodPayloadEntry>
    ): String {
        val compatArr = compatibleVersionCodes.joinToString(",")
        val abisArr = supportedAbis.joinToString(",") { "\"${esc(it)}\"" }
        val libsArr = nativeLibBaseNames.joinToString(",") { "\"${esc(it)}\"" }
        val capsLine = if (schemaVersion >= 2) {
            val capsArr = requestedCapabilities.joinToString(",") { "\"${esc(it)}\"" }
            """  "requestedCapabilities": [$capsArr],""" + "\n"
        } else ""
        val scopesLine = if (modificationScopes.isNotEmpty()) {
            val scopesArr = modificationScopes.joinToString(",") { "\"${esc(it)}\"" }
            """  "modificationScopes": [$scopesArr],""" + "\n"
        } else ""
        val removeLine = if (removeEntries.isNotEmpty()) {
            val remArr = removeEntries.joinToString(",") { "\"${esc(it)}\"" }
            """  "removeEntries": [$remArr],""" + "\n"
        } else ""
        val depsArr = dependencies.joinToString(",\n") { d ->
            """    {"moduleId":"${esc(d.moduleId)}","minVersionCode":${d.minVersionCode},"optional":${d.optional}}"""
        }
        val payloadsArr = payloads.joinToString(",\n") { p ->
            val abiField = if (p.abi != null) ""","abi":"${esc(p.abi)}"""" else ""
            """    {"path":"${esc(p.path)}","type":"${esc(p.type)}","size":${p.size},"sha256":"${esc(p.sha256)}"$abiField}"""
        }
        return """{
  "schemaVersion": $schemaVersion,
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
  "supportedAbis": [$abisArr],
${capsLine}${scopesLine}${removeLine}  "entrypoint": {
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
 * Hardened .afmod container parser & verifier (schema v1 & v2).
 * - Never executes DEX, Lua, or native code inside the launcher process.
 * - Rejects ZipSlip, ZipBomb, duplicate ZIP entries, duplicate JSON keys, unlisted files,
 *   tampered SHA-256 payloads, non-16KB ELF libs, invalid API ranges, and invalid Ed25519 signatures.
 */
object AfmodParser {
    const val CURRENT_ASA_API_VERSION = AfmodApiNegotiator.MAX_SUPPORTED_ASA_API
    private const val MAX_LUA_SCRIPT_BYTES = 2L * 1024 * 1024
    private const val MAX_ASSET_BYTES = 8L * 1024 * 1024

    private val ALLOWED_ZIP_PREFIXES = setOf(
        "manifest.json",
        "META-INF/",
        "dex/",
        "lib/arm64-v8a/",
        "lua/",
        "assets/",
        "config/"
    )

    fun parseAndVerify(
        afmodBytes: ByteArray,
        builtinTrustedFingerprints: Set<String>,
        userPinnedFingerprints: Set<String> = emptySet(),
        requireValidSignature: Boolean = true,
        supportedMinApi: Int = AfmodApiNegotiator.MIN_SUPPORTED_ASA_API,
        supportedMaxApi: Int = AfmodApiNegotiator.MAX_SUPPORTED_ASA_API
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

        // Enforce schemaVersion vs supported runtime API (old v1 runtimes reject schema v2!)
        if (manifest.schemaVersion >= 2 && supportedMaxApi < 2) {
            throw AfmodFormatException(
                "Module uses .afmod schemaVersion ${manifest.schemaVersion}, which requires Asa API >= 2 (runtime max: v$supportedMaxApi)."
            )
        }

        // 3. Enforce semantic API version negotiation (both minAsaApiVersion AND maxAsaApiVersion!)
        val negotiatedApi = AfmodApiNegotiator.negotiate(
            minModuleApi = manifest.minAsaApiVersion,
            maxModuleApi = manifest.maxAsaApiVersion,
            supportedMin = supportedMinApi,
            supportedMax = supportedMaxApi
        )

        // 4. Enforce 100% payload completeness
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
        val luaScripts = linkedMapOf<String, ByteArray>()
        val moduleAssets = linkedMapOf<String, ByteArray>()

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
                    StrictJsonParser.parseObject(bytes)
                    defaultConfig = String(bytes, StandardCharsets.UTF_8)
                }
                "LUA" -> {
                    if (negotiatedApi < 2) {
                        throw AfmodFormatException("LUA payload '${p.path}' requires negotiated Asa API >= 2.")
                    }
                    if (!p.path.startsWith("lua/") || !p.path.endsWith(".lua")) {
                        throw AfmodFormatException("LUA payload '${p.path}' must reside under lua/*.lua.")
                    }
                    if (bytes.size.toLong() > MAX_LUA_SCRIPT_BYTES) {
                        throw AfmodFormatException("LUA payload '${p.path}' exceeds 2 MB limit.")
                    }
                    // Reject null bytes in Lua source (disallow precompiled Lua bytecode for safety)
                    if (bytes.size >= 4 && bytes[0] == 0x1B.toByte() && bytes[1] == 'L'.code.toByte()) {
                        throw AfmodFormatException("Precompiled Lua bytecode rejected in '${p.path}'; UTF-8 source required.")
                    }
                    val rel = p.path.removePrefix("lua/")
                    luaScripts[rel] = bytes
                }
                "ASSET" -> {
                    if (negotiatedApi < 2) {
                        throw AfmodFormatException("ASSET payload '${p.path}' requires negotiated Asa API >= 2.")
                    }
                    if (!p.path.startsWith("assets/")) {
                        throw AfmodFormatException("ASSET payload '${p.path}' must reside under assets/.")
                    }
                    if (bytes.size.toLong() > MAX_ASSET_BYTES) {
                        throw AfmodFormatException("ASSET payload '${p.path}' exceeds 8 MB limit.")
                    }
                    val rel = p.path.removePrefix("assets/")
                    moduleAssets[rel] = bytes
                }
                else -> throw AfmodFormatException("Unsupported payload type '${p.type}' for '${p.path}'.")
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
            maxAsaApiVersion = manifest.maxAsaApiVersion,
            negotiatedApiVersion = negotiatedApi,
            compatibleVersionCodes = manifest.compatibleVersionCodes,
            supportedAbis = manifest.supportedAbis,
            entryClassName = manifest.entryClass,
            dexBytes = finalDex,
            nativeLibsArm64 = nativeLibs,
            defaultConfigJson = defaultConfig,
            luaScripts = luaScripts,
            moduleAssets = moduleAssets,
            removeEntries = manifest.removeEntries,
            requestedCapabilities = manifest.requestedCapabilities,
            modificationScopes = manifest.modificationScopes,
            dependencies = manifest.dependencies,
            publisherKeySha256 = sigReport.publisherKeySha256,
            publisherTrustLevel = sigReport.trustLevel.name
        )

        return ParsedAfmod(
            manifest = manifest,
            rawManifestBytes = rawManifest,
            signatureReport = sigReport,
            modulePayload = payload,
            negotiatedApiVersion = negotiatedApi,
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
        if (schemaVersion !in 1..2) throw AfmodFormatException("Unsupported schemaVersion: $schemaVersion")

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
        val caps = (root["requestedCapabilities"] as? List<*>)
            ?.mapNotNull { it as? String }
            ?: emptyList()
        val scopes = (root["modificationScopes"] as? List<*>)
            ?.mapNotNull { it as? String }
            ?: emptyList()
        ScopePolicy.validateDeclaredScopes(scopes)

        val rawRemovals = root["removeEntries"]
        val removeEntries = if (rawRemovals == null) {
            emptyList()
        } else {
            val list = rawRemovals as? List<*>
                ?: throw AfmodFormatException("'removeEntries' in manifest.json must be an array of strings.")
            val strs = list.map { item ->
                item as? String ?: throw AfmodFormatException("All elements in 'removeEntries' must be strings.")
            }
            AfmodRemoveEntryPolicy.validateAll(strs)
        }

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
            requestedCapabilities = caps,
            modificationScopes = scopes,
            removeEntries = removeEntries,
            dependencies = deps,
            payloads = payloads
        )
    }
}
