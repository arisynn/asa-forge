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
import com.asaforge.module.model.ApkEntryMutation
import com.asaforge.module.model.ApkEntryMutationSummary
import com.asaforge.module.model.ApkEntryOperation
import com.asaforge.module.model.ApkEntryRemoval
import com.asaforge.module.model.AsaModulePayload
import com.asaforge.module.model.ModuleDependency
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class AfmodFormatException(message: String) : IllegalArgumentException(message)

/**
 * Validates APK entry paths declared in .afmod manifest.json "removeEntries".
 *
 * Custom policy for explicitly named APK ZIP entries:
 * - Allows exact relative file paths in any APK directory or at the archive root.
 * - No file-type or directory allowlist/denylist is applied.
 * - Rejects unsafe paths, wildcards, control characters, duplicates, or >100 entries.
 * - This validates names only; the patcher must handle removal and APK integrity.
 *   Removing essential files may make the resulting APK unusable.
 */
object AfmodRemoveEntryPolicy {
    const val MAX_REMOVE_ENTRIES = 100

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

    fun validateRemovalSpecs(entries: List<ApkEntryRemoval>): List<ApkEntryRemoval> {
        if (entries.isEmpty()) return emptyList()
        if (entries.size > MAX_REMOVE_ENTRIES) {
            throw AfmodFormatException(
                "Too many removeEntries (${entries.size}); maximum allowed per module is $MAX_REMOVE_ENTRIES."
            )
        }
        val seen = HashSet<Pair<String, String>>(entries.size)
        val out = ArrayList<ApkEntryRemoval>(entries.size)
        for (spec in entries) {
            val targetApk = spec.targetApk?.let { AfmodApkEntryPolicy.validateTargetApk(it) }
            val path = validateSingle(spec.destinationPath)
            val key = (targetApk?.lowercase(Locale.ROOT) ?: "*") to path
            if (!seen.add(key)) {
                throw AfmodFormatException("Duplicate entry in removeEntries: '${spec.displayLabel()}'.")
            }
            out += ApkEntryRemoval(targetApk = targetApk, destinationPath = path)
        }
        return out
    }

    fun validateSingle(rawPath: String): String {
        val path = rawPath.trim()
        if (path.isEmpty()) {
            throw AfmodFormatException("Blank path in removeEntries is not allowed.")
        }
        if (path.startsWith("/") || path.endsWith("/") || path.contains('\\') || path.contains("..") ||
            path.contains(':') || path.split('/').any { it.isEmpty() || it == "." }) {
            throw AfmodFormatException("Invalid or unsafe path in removeEntries: '$rawPath'.")
        }
        if (path.any { it == '*' || it == '?' || it.isISOControl() }) {
            throw AfmodFormatException("Wildcards or control characters are forbidden in removeEntries: '$rawPath'.")
        }
        return path
    }
}

/**
 * Policy & content validator for targeted APK entry add/replace operations in .afmod v2.2.3+.
 * - Permits exact relative paths in any APK directory or archive root (base.apk or specific split APK).
 * - Blocks path traversal, wildcards, control chars, duplicate/conflicting destinations,
 *   stale APK signature metadata smuggling, and overwriting Asa Forge internal metadata.
 * - Validates payload integrity by file type (DEX magic, ARM64 16KB ELF, binary AXML, resources.arsc, JSON).
 */
object AfmodApkEntryPolicy {
    const val MAX_MUTATION_ENTRIES = 200
    const val MAX_SINGLE_ENTRY_BYTES = 32L * 1024L * 1024L

    val SIGNATURE_META_REGEX =
        Regex("^META-INF/(MANIFEST\\.MF|.+\\.(SF|RSA|DSA|EC)|stamp-cert-sha256)$", RegexOption.IGNORE_CASE)

    private val PROTECTED_ASAFORGE_META = setOf(
        "assets/asaforge/runtime-config.json",
        "assets/asaforge/patch-manifest.json",
        "assets/asaforge/diagnostics-config.json"
    )

    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_XML_TYPE = 0x0003
    private const val EI_CLASS_64 = 2
    private const val EM_AARCH64 = 183

    fun validateTargetApk(rawTarget: String): String {
        val target = rawTarget.trim()
        if (target.isEmpty()) {
            throw AfmodFormatException("Blank targetApk is not allowed.")
        }
        if (target.contains('/') || target.contains('\\') || target.contains("..") ||
            target.contains(':') || target == "." ||
            target.any { it == '*' || it == '?' || it.isISOControl() }
        ) {
            throw AfmodFormatException("Invalid or unsafe targetApk: '$rawTarget'.")
        }
        return target
    }

    fun validateDestinationPath(rawPath: String, operation: ApkEntryOperation): String {
        val path = try {
            AfmodRemoveEntryPolicy.validateSingle(rawPath)
        } catch (e: AfmodFormatException) {
            throw AfmodFormatException(
                "Invalid destinationPath for ${operation.name}: '${rawPath}' (${e.message})"
            )
        }
        if (operation == ApkEntryOperation.ADD || operation == ApkEntryOperation.REPLACE) {
            if (SIGNATURE_META_REGEX.matches(path)) {
                throw AfmodFormatException(
                    "Signature metadata '$path' cannot be written via ${operation.name}; Asa Forge strips old signatures and re-signs all APKs."
                )
            }
            if (path.lowercase(Locale.ROOT) in PROTECTED_ASAFORGE_META) {
                throw AfmodFormatException(
                    "Asa Forge managed metadata '$path' cannot be modified via ${operation.name}."
                )
            }
            if (operation == ApkEntryOperation.ADD && path.equals("AndroidManifest.xml", ignoreCase = true)) {
                throw AfmodFormatException(
                    "AndroidManifest.xml cannot be added via addEntries (use replaceEntries instead)."
                )
            }
        }
        return path
    }

    fun validatePayloadBytes(destinationPath: String, bytes: ByteArray, operation: ApkEntryOperation) {
        if (bytes.size.toLong() > MAX_SINGLE_ENTRY_BYTES) {
            throw AfmodFormatException(
                "${operation.name} payload '$destinationPath' exceeds 32 MB single-entry limit (${bytes.size} bytes)."
            )
        }
        val lower = destinationPath.lowercase(Locale.ROOT)
        when {
            lower.endsWith(".dex") -> validateDexHeader(bytes, destinationPath)
            lower.endsWith(".so") -> validateNativeLibrary(bytes, destinationPath, lower)
            lower == "androidmanifest.xml" -> validateBinaryAxmlHeader(bytes, destinationPath)
            lower == "resources.arsc" -> validateResourcesArscHeader(bytes, destinationPath)
            lower.endsWith(".json") -> {
                try {
                    StrictJsonParser.parseAny(bytes)
                } catch (e: Exception) {
                    throw AfmodFormatException(
                        "Invalid JSON payload for '$destinationPath': ${e.message}"
                    )
                }
            }
        }
    }

    fun validateModuleMutations(
        addEntries: List<ApkEntryMutation>,
        replaceEntries: List<ApkEntryMutation>,
        removeSpecs: List<ApkEntryRemoval>
    ) {
        val totalMutations = addEntries.size + replaceEntries.size
        if (totalMutations > MAX_MUTATION_ENTRIES) {
            throw AfmodFormatException(
                "Too many add/replace entries ($totalMutations); maximum allowed per module is $MAX_MUTATION_ENTRIES."
            )
        }
        val validatedRemovals = AfmodRemoveEntryPolicy.validateRemovalSpecs(removeSpecs)
        val claimed = HashMap<Pair<String, String>, ApkEntryOperation>()
        val wildcardRemovals = HashSet<String>()

        for (rem in validatedRemovals) {
            if (rem.targetApk == null) {
                wildcardRemovals += rem.destinationPath
            } else {
                claimed[rem.targetApk.lowercase(Locale.ROOT) to rem.destinationPath] = ApkEntryOperation.REMOVE
            }
        }

        fun claimMutation(m: ApkEntryMutation, expectedOp: ApkEntryOperation) {
            if (m.operation != expectedOp) {
                throw AfmodFormatException(
                    "Mutation operation mismatch on '${m.destinationPath}': expected $expectedOp, got ${m.operation}."
                )
            }
            val targetApk = validateTargetApk(m.targetApk)
            val destPath = validateDestinationPath(m.destinationPath, expectedOp)
            validatePayloadBytes(destPath, m.payloadBytes, expectedOp)
            if (m.sha256.isNotBlank()) {
                val actualSha = Sha256Util.hex(m.payloadBytes)
                if (!actualSha.equals(m.sha256, ignoreCase = true)) {
                    throw AfmodFormatException(
                        "Mutation SHA-256 mismatch on '$targetApk::$destPath': expected ${m.sha256}, got $actualSha."
                    )
                }
            }
            if (destPath in wildcardRemovals) {
                throw AfmodFormatException(
                    "Conflicting operations in same module for '$targetApk::$destPath': REMOVE conflicts with ${expectedOp.name}."
                )
            }
            val key = targetApk.lowercase(Locale.ROOT) to destPath
            val prev = claimed.put(key, expectedOp)
            if (prev != null) {
                throw AfmodFormatException(
                    "Duplicate or conflicting entry mutation in same module for '$targetApk::$destPath' ($prev vs $expectedOp)."
                )
            }
        }

        for (add in addEntries) claimMutation(add, ApkEntryOperation.ADD)
        for (rep in replaceEntries) claimMutation(rep, ApkEntryOperation.REPLACE)
    }

    private fun validateDexHeader(bytes: ByteArray, path: String) {
        if (bytes.size < 8 ||
            bytes[0] != 'd'.code.toByte() ||
            bytes[1] != 'e'.code.toByte() ||
            bytes[2] != 'x'.code.toByte() ||
            bytes[3] != '\n'.code.toByte() ||
            bytes[4] !in '0'.code.toByte()..'9'.code.toByte() ||
            bytes[5] !in '0'.code.toByte()..'9'.code.toByte() ||
            bytes[6] !in '0'.code.toByte()..'9'.code.toByte() ||
            bytes[7] != 0.toByte()
        ) {
            throw AfmodFormatException("Invalid DEX magic header in APK entry payload '$path'.")
        }
    }

    private fun validateNativeLibrary(bytes: ByteArray, path: String, lowerPath: String) {
        if (lowerPath.startsWith("lib/arm64-v8a/")) {
            val elf = Elf16KbValidator.validate(bytes)
            if (!elf.validArm64 || !elf.aligned16Kb) {
                throw AfmodFormatException(
                    "ARM64 native library '$path' failed 16 KB ELF alignment validation: ${elf.error}"
                )
            }
            return
        }
        if (bytes.size < 64 ||
            bytes[0] != 0x7F.toByte() ||
            bytes[1] != 'E'.code.toByte() ||
            bytes[2] != 'L'.code.toByte() ||
            bytes[3] != 'F'.code.toByte()
        ) {
            throw AfmodFormatException("Invalid ELF magic header in native library payload '$path'.")
        }
        val eiClass = bytes[4].toInt() and 0xFF
        val eMachine = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getShort(18).toInt() and 0xFFFF
        if (eiClass == EI_CLASS_64 && eMachine == EM_AARCH64) {
            val elf = Elf16KbValidator.validate(bytes)
            if (!elf.aligned16Kb) {
                throw AfmodFormatException(
                    "ARM64 native library '$path' failed 16 KB ELF alignment validation: ${elf.error}"
                )
            }
        }
    }

    private fun validateBinaryAxmlHeader(bytes: ByteArray, path: String) {
        if (bytes.size < 16) {
            throw AfmodFormatException("Invalid binary AXML in '$path': file too small (${bytes.size} bytes).")
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val chunkType = buf.getShort(0).toInt() and 0xFFFF
        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val totalSize = buf.getInt(4)
        if (chunkType != RES_XML_TYPE || headerSize < 8 || totalSize < headerSize || totalSize > bytes.size) {
            throw AfmodFormatException(
                "Invalid binary AndroidManifest.xml header in '$path' (type=0x${chunkType.toString(16)}, header=$headerSize, size=$totalSize)."
            )
        }
    }

    private fun validateResourcesArscHeader(bytes: ByteArray, path: String) {
        if (bytes.size < 12) {
            throw AfmodFormatException("Invalid resources.arsc in '$path': file too small (${bytes.size} bytes).")
        }
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
        val chunkType = buf.getShort(0).toInt() and 0xFFFF
        val headerSize = buf.getShort(2).toInt() and 0xFFFF
        val totalSize = buf.getInt(4)
        if (chunkType != RES_TABLE_TYPE || headerSize < 12 || totalSize < headerSize || totalSize > bytes.size) {
            throw AfmodFormatException(
                "Invalid resources.arsc header in '$path' (type=0x${chunkType.toString(16)}, header=$headerSize, size=$totalSize)."
            )
        }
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
    val addEntries: List<ApkEntryMutationSummary> = emptyList(),
    val replaceEntries: List<ApkEntryMutationSummary> = emptyList(),
    val removeEntries: List<String> = emptyList(),
    val removeEntrySpecs: List<ApkEntryRemoval> = emptyList(),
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
        addEntries: List<ApkEntryMutation> = emptyList(),
        replaceEntries: List<ApkEntryMutation> = emptyList(),
        removeEntries: List<String> = emptyList(),
        removeEntrySpecs: List<ApkEntryRemoval> = emptyList(),
        requestedCapabilities: List<String> = emptyList(),
        modificationScopes: List<String> = emptyList(),
        dependencies: List<ModuleDependency> = emptyList(),
        minAsaApiVersion: Int = if (luaScripts.isNotEmpty() || moduleAssets.isNotEmpty() || addEntries.isNotEmpty() || replaceEntries.isNotEmpty() || removeEntries.isNotEmpty() || removeEntrySpecs.isNotEmpty() || requestedCapabilities.isNotEmpty()) 2 else 1,
        maxAsaApiVersion: Int = minAsaApiVersion,
        schemaVersion: Int = if (luaScripts.isNotEmpty() || moduleAssets.isNotEmpty() || addEntries.isNotEmpty() || replaceEntries.isNotEmpty() || removeEntries.isNotEmpty() || removeEntrySpecs.isNotEmpty() || requestedCapabilities.isNotEmpty() || minAsaApiVersion >= 2) 2 else 1,
        supportedAbis: List<String> = listOf("arm64-v8a"),
        publisherPrivateKey: PrivateKey,
        publisherPublicKeyDer: ByteArray
    ): ByteArray {
        require(minAsaApiVersion >= 1) { "minAsaApiVersion must be >= 1" }
        require(maxAsaApiVersion >= minAsaApiVersion) { "maxAsaApiVersion must be >= minAsaApiVersion" }
        require(schemaVersion in 1..2) { "schemaVersion must be 1 or 2" }
        ScopePolicy.validateDeclaredScopes(modificationScopes)
        val combinedRemovals = if (removeEntrySpecs.isNotEmpty()) {
            removeEntrySpecs + removeEntries.map { ApkEntryRemoval(targetApk = null, destinationPath = it) }
        } else {
            removeEntries.map { ApkEntryRemoval(targetApk = null, destinationPath = it) }
        }
        val validatedRemovalSpecs = AfmodRemoveEntryPolicy.validateRemovalSpecs(combinedRemovals)
        AfmodApkEntryPolicy.validateModuleMutations(
            addEntries = addEntries,
            replaceEntries = replaceEntries,
            removeSpecs = validatedRemovalSpecs
        )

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

        // 6. Optional targeted APK addEntries / replaceEntries (schema v2 / API v2+)
        fun safeLeafName(destPath: String): String {
            val leaf = destPath.substringAfterLast('/')
            return leaf.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "entry.bin" }
        }

        val addSummaries = mutableListOf<ApkEntryMutationSummary>()
        for ((idx, item) in addEntries.withIndex()) {
            val targetApk = AfmodApkEntryPolicy.validateTargetApk(item.targetApk)
            val destPath = AfmodApkEntryPolicy.validateDestinationPath(item.destinationPath, ApkEntryOperation.ADD)
            val sha = Sha256Util.hex(item.payloadBytes)
            val archivePath = "apk_entries/add/${String.format(Locale.US, "%04d", idx)}_${safeLeafName(destPath)}"
            zipPayloads[archivePath] = item.payloadBytes
            payloadEntries += AfmodPayloadEntry(
                path = archivePath,
                type = "APK_ADD",
                size = item.payloadBytes.size.toLong(),
                sha256 = sha
            )
            addSummaries += ApkEntryMutationSummary(
                operation = ApkEntryOperation.ADD,
                targetApk = targetApk,
                destinationPath = destPath,
                payloadPath = archivePath,
                size = item.payloadBytes.size.toLong(),
                sha256 = sha,
                storeUncompressed = item.storeUncompressed
            )
        }

        val replaceSummaries = mutableListOf<ApkEntryMutationSummary>()
        for ((idx, item) in replaceEntries.withIndex()) {
            val targetApk = AfmodApkEntryPolicy.validateTargetApk(item.targetApk)
            val destPath = AfmodApkEntryPolicy.validateDestinationPath(item.destinationPath, ApkEntryOperation.REPLACE)
            val sha = Sha256Util.hex(item.payloadBytes)
            val archivePath = "apk_entries/replace/${String.format(Locale.US, "%04d", idx)}_${safeLeafName(destPath)}"
            zipPayloads[archivePath] = item.payloadBytes
            payloadEntries += AfmodPayloadEntry(
                path = archivePath,
                type = "APK_REPLACE",
                size = item.payloadBytes.size.toLong(),
                sha256 = sha
            )
            replaceSummaries += ApkEntryMutationSummary(
                operation = ApkEntryOperation.REPLACE,
                targetApk = targetApk,
                destinationPath = destPath,
                payloadPath = archivePath,
                size = item.payloadBytes.size.toLong(),
                sha256 = sha,
                storeUncompressed = item.storeUncompressed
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
            addEntries = addSummaries,
            replaceEntries = replaceSummaries,
            removeEntries = validatedRemovalSpecs,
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
        addEntries: List<ApkEntryMutationSummary>,
        replaceEntries: List<ApkEntryMutationSummary>,
        removeEntries: List<ApkEntryRemoval>,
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
        fun formatMutationArray(field: String, items: List<ApkEntryMutationSummary>): String {
            if (items.isEmpty()) return ""
            val body = items.joinToString(",\n") { m ->
                val storeField = if (m.storeUncompressed != null) ""","storeUncompressed":${m.storeUncompressed}""" else ""
                """    {"targetApk":"${esc(m.targetApk)}","destinationPath":"${esc(m.destinationPath)}","payloadPath":"${esc(m.payloadPath)}","size":${m.size},"sha256":"${esc(m.sha256)}"$storeField}"""
            }
            return """  "$field": [""" + "\n" + body + "\n  ],\n"
        }
        val addLine = formatMutationArray("addEntries", addEntries)
        val replaceLine = formatMutationArray("replaceEntries", replaceEntries)
        val removeLine = if (removeEntries.isNotEmpty()) {
            val remArr = removeEntries.joinToString(",") { r ->
                if (r.targetApk.isNullOrBlank()) {
                    "\"${esc(r.destinationPath)}\""
                } else {
                    """{"targetApk":"${esc(r.targetApk)}","destinationPath":"${esc(r.destinationPath)}"}"""
                }
            }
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
${capsLine}${scopesLine}${addLine}${replaceLine}${removeLine}  "entrypoint": {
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
        "config/",
        "apk_entries/"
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
        val apkAddPayloads = linkedMapOf<String, ByteArray>()
        val apkReplacePayloads = linkedMapOf<String, ByteArray>()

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
                "APK_ADD" -> {
                    if (negotiatedApi < 2) {
                        throw AfmodFormatException("APK_ADD payload '${p.path}' requires negotiated Asa API >= 2.")
                    }
                    if (!p.path.startsWith("apk_entries/add/")) {
                        throw AfmodFormatException("APK_ADD payload '${p.path}' must reside under apk_entries/add/.")
                    }
                    if (bytes.size.toLong() > AfmodApkEntryPolicy.MAX_SINGLE_ENTRY_BYTES) {
                        throw AfmodFormatException("APK_ADD payload '${p.path}' exceeds 32 MB limit.")
                    }
                    apkAddPayloads[p.path] = bytes
                }
                "APK_REPLACE" -> {
                    if (negotiatedApi < 2) {
                        throw AfmodFormatException("APK_REPLACE payload '${p.path}' requires negotiated Asa API >= 2.")
                    }
                    if (!p.path.startsWith("apk_entries/replace/")) {
                        throw AfmodFormatException("APK_REPLACE payload '${p.path}' must reside under apk_entries/replace/.")
                    }
                    if (bytes.size.toLong() > AfmodApkEntryPolicy.MAX_SINGLE_ENTRY_BYTES) {
                        throw AfmodFormatException("APK_REPLACE payload '${p.path}' exceeds 32 MB limit.")
                    }
                    apkReplacePayloads[p.path] = bytes
                }
                else -> throw AfmodFormatException("Unsupported payload type '${p.type}' for '${p.path}'.")
            }
        }

        // Bind verified APK_ADD / APK_REPLACE payloads to manifest addEntries / replaceEntries
        val resolvedAddEntries = mutableListOf<ApkEntryMutation>()
        val usedAddPayloadPaths = HashSet<String>()
        for (spec in manifest.addEntries) {
            if (negotiatedApi < 2) {
                throw AfmodFormatException("addEntries requires negotiated Asa API >= 2.")
            }
            val bytes = apkAddPayloads[spec.payloadPath]
                ?: throw AfmodFormatException(
                    "addEntries '${spec.destinationPath}' references missing APK_ADD payload '${spec.payloadPath}'."
                )
            if (!usedAddPayloadPaths.add(spec.payloadPath)) {
                throw AfmodFormatException("Duplicate payloadPath reference in addEntries: '${spec.payloadPath}'.")
            }
            if (bytes.size.toLong() != spec.size) {
                throw AfmodFormatException(
                    "addEntries size mismatch for '${spec.destinationPath}': expected ${spec.size}, got ${bytes.size}."
                )
            }
            val actualSha = Sha256Util.hex(bytes)
            if (!actualSha.equals(spec.sha256, ignoreCase = true)) {
                throw AfmodFormatException(
                    "addEntries SHA-256 mismatch for '${spec.destinationPath}': expected ${spec.sha256}, got $actualSha."
                )
            }
            resolvedAddEntries += ApkEntryMutation(
                operation = ApkEntryOperation.ADD,
                targetApk = spec.targetApk,
                destinationPath = spec.destinationPath,
                payloadBytes = bytes,
                sha256 = actualSha,
                storeUncompressed = spec.storeUncompressed
            )
        }
        val orphanAddPayloads = apkAddPayloads.keys - usedAddPayloadPaths
        if (orphanAddPayloads.isNotEmpty()) {
            throw AfmodFormatException("Unreferenced APK_ADD payload entries found in .afmod: $orphanAddPayloads")
        }

        val resolvedReplaceEntries = mutableListOf<ApkEntryMutation>()
        val usedReplacePayloadPaths = HashSet<String>()
        for (spec in manifest.replaceEntries) {
            if (negotiatedApi < 2) {
                throw AfmodFormatException("replaceEntries requires negotiated Asa API >= 2.")
            }
            val bytes = apkReplacePayloads[spec.payloadPath]
                ?: throw AfmodFormatException(
                    "replaceEntries '${spec.destinationPath}' references missing APK_REPLACE payload '${spec.payloadPath}'."
                )
            if (!usedReplacePayloadPaths.add(spec.payloadPath)) {
                throw AfmodFormatException("Duplicate payloadPath reference in replaceEntries: '${spec.payloadPath}'.")
            }
            if (bytes.size.toLong() != spec.size) {
                throw AfmodFormatException(
                    "replaceEntries size mismatch for '${spec.destinationPath}': expected ${spec.size}, got ${bytes.size}."
                )
            }
            val actualSha = Sha256Util.hex(bytes)
            if (!actualSha.equals(spec.sha256, ignoreCase = true)) {
                throw AfmodFormatException(
                    "replaceEntries SHA-256 mismatch for '${spec.destinationPath}': expected ${spec.sha256}, got $actualSha."
                )
            }
            resolvedReplaceEntries += ApkEntryMutation(
                operation = ApkEntryOperation.REPLACE,
                targetApk = spec.targetApk,
                destinationPath = spec.destinationPath,
                payloadBytes = bytes,
                sha256 = actualSha,
                storeUncompressed = spec.storeUncompressed
            )
        }
        val orphanReplacePayloads = apkReplacePayloads.keys - usedReplacePayloadPaths
        if (orphanReplacePayloads.isNotEmpty()) {
            throw AfmodFormatException("Unreferenced APK_REPLACE payload entries found in .afmod: $orphanReplacePayloads")
        }

        AfmodApkEntryPolicy.validateModuleMutations(
            addEntries = resolvedAddEntries,
            replaceEntries = resolvedReplaceEntries,
            removeSpecs = manifest.removeEntrySpecs
        )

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
            addEntries = resolvedAddEntries,
            replaceEntries = resolvedReplaceEntries,
            removeEntries = manifest.removeEntries,
            removeEntrySpecs = manifest.removeEntrySpecs,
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

        fun parseMutationArray(field: String, op: ApkEntryOperation): List<ApkEntryMutationSummary> {
            val raw = root[field] ?: return emptyList()
            val list = raw as? List<*>
                ?: throw AfmodFormatException("'$field' in manifest.json must be an array of objects.")
            return list.map { item ->
                val obj = item as? Map<String, Any?>
                    ?: throw AfmodFormatException("All elements in '$field' must be JSON objects.")
                val targetApk = AfmodApkEntryPolicy.validateTargetApk(
                    (obj["targetApk"] as? String) ?: ApkEntryMutation.DEFAULT_TARGET_APK
                )
                val rawDest = (obj["destinationPath"] as? String)
                    ?: (obj["path"] as? String)
                    ?: throw AfmodFormatException("Missing 'destinationPath' in '$field' entry.")
                val destPath = AfmodApkEntryPolicy.validateDestinationPath(rawDest, op)
                val payloadPath = reqStr(obj, "payloadPath")
                val size = (obj["size"] as? Number)?.toLong()
                    ?: throw AfmodFormatException("Missing 'size' in '$field' entry for '$destPath'.")
                val sha256 = reqStr(obj, "sha256")
                val storeUncompressed = obj["storeUncompressed"] as? Boolean
                ApkEntryMutationSummary(
                    operation = op,
                    targetApk = targetApk,
                    destinationPath = destPath,
                    payloadPath = payloadPath,
                    size = size,
                    sha256 = sha256,
                    storeUncompressed = storeUncompressed
                )
            }
        }

        val addEntries = parseMutationArray("addEntries", ApkEntryOperation.ADD)
        val replaceEntries = parseMutationArray("replaceEntries", ApkEntryOperation.REPLACE)

        val rawRemovals = root["removeEntries"]
        val removeEntrySpecs = if (rawRemovals == null) {
            emptyList()
        } else {
            val list = rawRemovals as? List<*>
                ?: throw AfmodFormatException("'removeEntries' in manifest.json must be an array.")
            val parsedSpecs = list.map { item ->
                when (item) {
                    is String -> ApkEntryRemoval(targetApk = null, destinationPath = item)
                    is Map<*, *> -> {
                        @Suppress("UNCHECKED_CAST")
                        val obj = item as Map<String, Any?>
                        val tApk = (obj["targetApk"] as? String)?.takeIf { it.isNotBlank() }
                        val dest = (obj["destinationPath"] as? String)
                            ?: (obj["path"] as? String)
                            ?: throw AfmodFormatException("Missing 'destinationPath' in removeEntries object.")
                        ApkEntryRemoval(targetApk = tApk, destinationPath = dest)
                    }
                    else -> throw AfmodFormatException(
                        "All elements in 'removeEntries' must be strings or {targetApk, destinationPath} objects."
                    )
                }
            }
            AfmodRemoveEntryPolicy.validateRemovalSpecs(parsedSpecs)
        }
        val removeEntries = removeEntrySpecs.map { it.displayLabel() }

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
            addEntries = addEntries,
            replaceEntries = replaceEntries,
            removeEntries = removeEntries,
            removeEntrySpecs = removeEntrySpecs,
            dependencies = deps,
            payloads = payloads
        )
    }
}
