/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

import com.asaforge.guard.security.StrictJsonParser
import java.io.File
import java.nio.charset.StandardCharsets

class TargetDescriptorException(message: String) : IllegalArgumentException(message)

/**
 * Dynamic, data-driven Target Registry merging built-in reference descriptors with locally registered
 * *.target.json descriptors. Allows supporting new authorized applications with zero hardcoded package
 * changes in launcher or core.
 */
class TargetRegistryStore(
    private val storeDir: File? = null,
    includeBuiltins: Boolean = true
) {
    companion object {
        private val PKG_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+$")

        val BUILTIN_DESCRIPTORS: List<TargetDescriptor> = listOf(
            TargetDescriptor(
                packageName = TargetAuthorizationPolicy.SANDBOX_BASIC_PACKAGE,
                displayName = "Asa Sandbox Basic",
                shortName = "Sandbox Basic",
                kindLabel = "Single APK",
                engineFamily = "ANDROID_JVM",
                hostContract = HostContractType.EXPLICIT_ASA_BRIDGE,
                distributionChannel = "SELF_BUILT",
                commercial = false,
                authorizationBasis = AuthorizationBasis.SELF_OWNED_SANDBOX,
                authorizationReference = "Built-in Asa Forge reference target (MPL-2.0)",
                isMultiSplit = false,
                supportsLuaHost = false,
                requiresNativeBridge = false,
                description = "Self-owned single-APK Android 16 ARM64 multi-module reference target.",
                builtIn = true,
                showInLauncherSwitcher = true
            ),
            TargetDescriptor(
                packageName = TargetAuthorizationPolicy.SANDBOX_SPLIT_PACKAGE,
                displayName = "Asa Sandbox Split",
                shortName = "Sandbox Split",
                kindLabel = "Multi-Split",
                engineFamily = "NATIVE_MULTI_SPLIT",
                hostContract = HostContractType.EXPLICIT_ASA_BRIDGE,
                distributionChannel = "SELF_BUILT",
                commercial = false,
                authorizationBasis = AuthorizationBasis.SELF_OWNED_SANDBOX,
                authorizationReference = "Built-in Asa Forge multi-split reference target (MPL-2.0)",
                isMultiSplit = true,
                supportsLuaHost = false,
                requiresNativeBridge = false,
                description = "Self-owned bundletool multi-split Android 16 ARM64 reference target.",
                builtIn = true,
                showInLauncherSwitcher = true
            ),
            TargetDescriptor(
                packageName = TargetAuthorizationPolicy.SANDBOX_LUA_PACKAGE,
                displayName = "Asa Sandbox Lua",
                shortName = "Sandbox Lua",
                kindLabel = "C++ / Lua 5.4",
                engineFamily = "NATIVE_CPP_LUA54",
                hostContract = HostContractType.LUA_HOST_ADAPTER,
                distributionChannel = "SELF_BUILT",
                commercial = false,
                authorizationBasis = AuthorizationBasis.SELF_OWNED_SANDBOX,
                authorizationReference = "Built-in Asa Forge C++17 + Lua 5.4.7 reference target (MPL-2.0)",
                isMultiSplit = false,
                supportsLuaHost = true,
                requiresNativeBridge = true,
                description = "Self-owned Android 16 ARM64 C++17 + Lua 5.4 + GLSurfaceView native runtime reference target.",
                builtIn = true,
                showInLauncherSwitcher = true
            ),
            TargetDescriptor(
                packageName = TargetAuthorizationPolicy.LEGACY_WILDRE_TARGET_PACKAGE,
                displayName = "Test Target App (Legacy v0.1)",
                shortName = "Legacy Target",
                kindLabel = "Legacy",
                engineFamily = "ANDROID_JVM",
                hostContract = HostContractType.EXPLICIT_ASA_BRIDGE,
                distributionChannel = "SELF_BUILT",
                commercial = false,
                authorizationBasis = AuthorizationBasis.SELF_OWNED_SANDBOX,
                authorizationReference = "Legacy v0.1.1 self-owned reference target",
                isMultiSplit = false,
                supportsLuaHost = false,
                requiresNativeBridge = false,
                description = "Legacy v0.1.1 self-owned sandbox target retained for backward compatibility.",
                builtIn = true,
                showInLauncherSwitcher = false
            )
        )

        @Suppress("UNCHECKED_CAST")
        fun parseDescriptorJson(rawJsonBytes: ByteArray): TargetDescriptor {
            val root = try {
                StrictJsonParser.parseObject(rawJsonBytes)
            } catch (e: Exception) {
                throw TargetDescriptorException("Invalid target descriptor JSON: ${e.message}")
            }

            fun reqStr(m: Map<String, Any?>, key: String): String =
                (m[key] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                    ?: throw TargetDescriptorException("Missing or blank required field '$key' in target descriptor.")

            val schemaVersion = (root["schemaVersion"] as? Number)?.toInt() ?: 1
            if (schemaVersion != 1) {
                throw TargetDescriptorException("Unsupported target descriptor schemaVersion=$schemaVersion (expected 1).")
            }

            val pkg = reqStr(root, "packageName")
            if (!PKG_REGEX.matches(pkg)) {
                throw TargetDescriptorException("Invalid Android packageName '$pkg' in target descriptor.")
            }
            val displayName = reqStr(root, "displayName")
            val shortName = (root["shortName"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: displayName
            val kindLabel = (root["kindLabel"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "External App"
            val engineFamily = (root["engineFamily"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "ANDROID_JVM"
            val hostContractStr = (root["hostContract"] as? String)?.trim()?.uppercase() ?: "JVM_APP_COMPONENT_FACTORY"
            val hostContract = runCatching { HostContractType.valueOf(hostContractStr) }.getOrElse {
                throw TargetDescriptorException("Unknown hostContract '$hostContractStr'.")
            }
            val distChannel = (root["distributionChannel"] as? String)?.trim()?.takeIf { it.isNotEmpty() } ?: "DIRECT_APK"
            val commercial = (root["commercial"] as? Boolean) ?: false

            val authObj = root["authorization"] as? Map<String, Any?>
            val basisStr = ((authObj?.get("basis") as? String) ?: (root["authorizationBasis"] as? String) ?: "UNVERIFIED_THIRD_PARTY")
                .trim().uppercase()
            val authBasis = runCatching { AuthorizationBasis.valueOf(basisStr) }.getOrElse {
                throw TargetDescriptorException("Unknown authorization basis '$basisStr'.")
            }
            val authRef = ((authObj?.get("reference") as? String) ?: (root["authorizationReference"] as? String) ?: "").trim()

            val techObj = root["technicalProfile"] as? Map<String, Any?>
            val requiredAbis = ((techObj?.get("requiredAbis") as? List<*>) ?: (root["requiredAbis"] as? List<*>))
                ?.mapNotNull { (it as? String)?.trim()?.takeIf { s -> s.isNotEmpty() } }
                ?.takeIf { it.isNotEmpty() }
                ?: listOf("arm64-v8a")
            val minVc = ((techObj?.get("minTargetVersionCode") as? Number) ?: (root["minTargetVersionCode"] as? Number))?.toLong()
            val maxVc = ((techObj?.get("maxTargetVersionCode") as? Number) ?: (root["maxTargetVersionCode"] as? Number))?.toLong()
            if (minVc != null && maxVc != null && maxVc < minVc) {
                throw TargetDescriptorException("maxTargetVersionCode ($maxVc) < minTargetVersionCode ($minVc).")
            }
            val isMultiSplit = (techObj?.get("multiSplitSupported") as? Boolean) ?: (root["isMultiSplit"] as? Boolean) ?: false
            val supportsLuaHost = (techObj?.get("supportsLuaHost") as? Boolean)
                ?: (root["supportsLuaHost"] as? Boolean)
                ?: (hostContract == HostContractType.LUA_HOST_ADAPTER)
            val requiresNativeBridge = (techObj?.get("requiresNativeBridge") as? Boolean)
                ?: (root["requiresNativeBridge"] as? Boolean)
                ?: supportsLuaHost

            val rawScopes = (root["allowedScopes"] as? List<*>)?.mapNotNull { it as? String }
            val allowedScopes = if (rawScopes == null) {
                ModificationScope.values().toSet()
            } else {
                ScopePolicy.validateDeclaredScopes(rawScopes)
            }

            val barriers = mutableListOf<IntegritySignal>()
            val rawBarriers = (root["verifiedBarriers"] as? List<*>) ?: (root["knownTechnicalBarriers"] as? List<*>)
            rawBarriers?.forEach { item ->
                when (item) {
                    is String -> if (item.isNotBlank()) {
                        // Plain string without concrete evidence is treated conservatively as STATIC_HEURISTIC indication
                        barriers += IntegritySignal(
                            code = item.trim(),
                            confidence = SignalConfidence.INDICATION,
                            summary = "Declared protection hint (unverified string entry): ${item.trim()}",
                            evidence = "",
                            stage = EvidenceStage.STATIC_HEURISTIC
                        )
                    }
                    is Map<*, *> -> {
                        val bm = item as Map<String, Any?>
                        val code = (bm["code"] as? String)?.trim().orEmpty()
                        val summary = (bm["summary"] as? String)?.trim().orEmpty().ifEmpty { code }
                        val evidence = (bm["evidence"] as? String)?.trim().orEmpty()
                        val confStr = (bm["confidence"] as? String)?.trim()?.uppercase() ?: "INDICATION"
                        val requestedConf = runCatching { SignalConfidence.valueOf(confStr) }.getOrDefault(SignalConfidence.INDICATION)
                        val stageStr = (bm["stage"] as? String)?.trim()?.uppercase()
                        val parsedStage = stageStr?.let { s -> runCatching { EvidenceStage.valueOf(s) }.getOrNull() }
                            ?: if (requestedConf == SignalConfidence.VERIFIED_BARRIER && evidence.isNotBlank()) {
                                EvidenceStage.STATIC_STRUCTURAL_PROOF
                            } else {
                                EvidenceStage.STATIC_HEURISTIC
                            }
                        // Require concrete evidence + non-heuristic stage for VERIFIED_BARRIER
                        val effectiveConf = if (requestedConf == SignalConfidence.VERIFIED_BARRIER &&
                            parsedStage != EvidenceStage.STATIC_HEURISTIC &&
                            evidence.isNotBlank()
                        ) {
                            SignalConfidence.VERIFIED_BARRIER
                        } else {
                            SignalConfidence.INDICATION
                        }
                        val effectiveStage = if (effectiveConf == SignalConfidence.INDICATION) {
                            EvidenceStage.STATIC_HEURISTIC
                        } else {
                            parsedStage
                        }
                        if (code.isNotEmpty()) {
                            barriers += IntegritySignal(code, effectiveConf, summary, evidence, effectiveStage)
                        }
                    }
                }
            }

            val description = (root["description"] as? String)?.trim().orEmpty()
            val showInSwitcher = (root["showInLauncherSwitcher"] as? Boolean) ?: true

            return TargetDescriptor(
                schemaVersion = schemaVersion,
                packageName = pkg,
                displayName = displayName,
                shortName = shortName,
                kindLabel = kindLabel,
                engineFamily = engineFamily,
                hostContract = hostContract,
                distributionChannel = distChannel,
                commercial = commercial,
                authorizationBasis = authBasis,
                authorizationReference = authRef,
                requiredAbis = requiredAbis,
                minTargetVersionCode = minVc,
                maxTargetVersionCode = maxVc,
                isMultiSplit = isMultiSplit,
                supportsLuaHost = supportsLuaHost,
                requiresNativeBridge = requiresNativeBridge,
                allowedScopes = allowedScopes,
                verifiedBarriers = barriers,
                description = description,
                builtIn = false,
                showInLauncherSwitcher = showInSwitcher
            )
        }

        fun serializeDescriptorJson(d: TargetDescriptor): String {
            fun esc(s: String) = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
            val abisArr = d.requiredAbis.joinToString(",") { "\"${esc(it)}\"" }
            val scopesArr = d.allowedScopes.sortedBy { it.name }.joinToString(",") { "\"${it.name}\"" }
            val barriersArr = d.verifiedBarriers.joinToString(",") { b ->
                """{"code":"${esc(b.code)}","confidence":"${b.confidence.name}","stage":"${b.stage.name}","summary":"${esc(b.summary)}","evidence":"${esc(b.evidence)}"}"""
            }
            return buildString {
                append("{\n")
                append("  \"schemaVersion\": 1,\n")
                append("  \"packageName\": \"${esc(d.packageName)}\",\n")
                append("  \"displayName\": \"${esc(d.displayName)}\",\n")
                append("  \"shortName\": \"${esc(d.shortName)}\",\n")
                append("  \"kindLabel\": \"${esc(d.kindLabel)}\",\n")
                append("  \"engineFamily\": \"${esc(d.engineFamily)}\",\n")
                append("  \"hostContract\": \"${d.hostContract.name}\",\n")
                append("  \"distributionChannel\": \"${esc(d.distributionChannel)}\",\n")
                append("  \"commercial\": ${d.commercial},\n")
                append("  \"authorization\": {\n")
                append("    \"basis\": \"${d.authorizationBasis.name}\",\n")
                append("    \"reference\": \"${esc(d.authorizationReference)}\"\n")
                append("  },\n")
                append("  \"technicalProfile\": {\n")
                append("    \"requiredAbis\": [$abisArr],\n")
                append("    \"minTargetVersionCode\": ${d.minTargetVersionCode ?: "null"},\n")
                append("    \"maxTargetVersionCode\": ${d.maxTargetVersionCode ?: "null"},\n")
                append("    \"multiSplitSupported\": ${d.isMultiSplit},\n")
                append("    \"supportsLuaHost\": ${d.supportsLuaHost},\n")
                append("    \"requiresNativeBridge\": ${d.requiresNativeBridge}\n")
                append("  },\n")
                append("  \"allowedScopes\": [$scopesArr],\n")
                append("  \"verifiedBarriers\": [$barriersArr],\n")
                append("  \"description\": \"${esc(d.description)}\",\n")
                append("  \"showInLauncherSwitcher\": ${d.showInLauncherSwitcher}\n")
                append("}\n")
            }
        }
    }

    private val builtinsByPkg: Map<String, TargetDescriptor> =
        if (includeBuiltins) BUILTIN_DESCRIPTORS.associateBy { it.packageName } else emptyMap()

    private val userDescriptors = linkedMapOf<String, TargetDescriptor>()

    init {
        loadPersistedFromDisk()
    }

    private fun loadPersistedFromDisk() {
        val dir = storeDir ?: return
        if (!dir.exists() || !dir.isDirectory) return
        dir.listFiles { f -> f.isFile && f.name.endsWith(".target.json") }
            ?.sortedBy { it.name }
            ?.forEach { file ->
                runCatching {
                    val desc = parseDescriptorJson(file.readBytes())
                    if (desc.packageName !in builtinsByPkg) {
                        userDescriptors[desc.packageName] = desc
                    }
                }
            }
    }

    @Synchronized
    fun registerDescriptor(descriptor: TargetDescriptor): TargetDescriptor {
        require(PKG_REGEX.matches(descriptor.packageName)) {
            "Invalid packageName '${descriptor.packageName}'."
        }
        require(descriptor.packageName !in builtinsByPkg) {
            "Built-in target '${descriptor.packageName}' cannot be overwritten."
        }
        val stored = descriptor.copy(builtIn = false)
        userDescriptors[stored.packageName] = stored
        storeDir?.let { dir ->
            dir.mkdirs()
            val safeName = stored.packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            File(dir, "$safeName.target.json").writeText(serializeDescriptorJson(stored), StandardCharsets.UTF_8)
        }
        return stored
    }

    @Synchronized
    fun importDescriptorJson(rawJsonBytes: ByteArray): TargetDescriptor {
        val parsed = parseDescriptorJson(rawJsonBytes)
        return registerDescriptor(parsed)
    }

    @Synchronized
    fun removeUserDescriptor(packageName: String): Boolean {
        val removed = userDescriptors.remove(packageName) != null
        storeDir?.let { dir ->
            val safeName = packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
            File(dir, "$safeName.target.json").delete()
        }
        return removed
    }

    @Synchronized
    fun findDescriptor(packageName: String): TargetDescriptor? =
        builtinsByPkg[packageName] ?: userDescriptors[packageName]

    @Synchronized
    fun listAllDescriptors(): List<TargetDescriptor> =
        builtinsByPkg.values.toList() + userDescriptors.values.toList()

    @Synchronized
    fun listSwitcherDescriptors(): List<TargetDescriptor> =
        listAllDescriptors().filter { it.showInLauncherSwitcher }
}
