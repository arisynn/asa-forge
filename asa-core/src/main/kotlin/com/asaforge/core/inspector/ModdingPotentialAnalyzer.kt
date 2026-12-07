/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.ApkEntrySummary
import com.asaforge.core.model.AppClassSurface
import com.asaforge.core.model.ConfidenceLevel
import com.asaforge.core.model.DifficultyLevel
import com.asaforge.core.model.ExcludedSystemCategory
import com.asaforge.core.model.ExcludedSystemFinding
import com.asaforge.core.model.LocalityStatus
import com.asaforge.core.model.ManifestSummary
import com.asaforge.core.model.ModdingCandidate
import com.asaforge.core.model.ModdingCategory
import com.asaforge.core.model.ModdingPotentialAnalysis
import com.asaforge.core.model.ModdingSurfaceSummary
import com.asaforge.core.model.RiskLevel
import java.util.Locale

/**
 * 100% Generic, read-only Modding Potential Analyzer for Deep Inspect.
 *
 * Principles:
 * - Zero hardcoded third-party app or game references.
 * - Static evidence ONLY (never claims runtime modifiability is guaranteed before runtime testing).
 * - Strictly separates billing/monetization, authentication/server, and integrity/DRM systems
 *   from local gameplay & UX modification candidates.
 */
object ModdingPotentialAnalyzer {

    const val STATIC_DISCLAIMER =
        "Analisis ini bersifat statis (read-only, tanpa mengubah APK). Temuan statis mengidentifikasi kandidat " +
            "potensial berdasarkan bukti struktur DEX, aset, dan engine — BUKAN bukti pasti bahwa fitur dapat " +
            "dimodifikasi sebelum diverifikasi pada runtime. Sistem pembelian, autentikasi, monetisasi, dan " +
            "proteksi integritas dipisahkan secara tegas di luar kandidat gameplay lokal."

    private val BILLING_MONETIZATION_TOKENS = setOf(
        "billing", "billingclient", "inapp", "iap", "purchase", "purchasing", "sku", "skudetails",
        "subscription", "subs", "receipt", "checkout", "payment", "paywall", "monetization", "monetize",
        "admob", "applovin", "ironsource", "unityads", "vungle", "rewarded", "interstitial", "premiumshop",
        "cashshop", "microtransaction", "entitlement"
    )
    private val AUTH_SERVER_TOKENS = setOf(
        "auth", "oauth", "login", "signin", "signup", "jwt", "accesstoken", "refreshtoken", "credential",
        "account", "firebaseauth", "playgames", "leaderboard", "multiplayer", "matchmaking", "pvp",
        "sync", "cloudsave", "websocket", "grpc", "retrofit", "okhttp", "apiclient", "backend", "server"
    )
    private val INTEGRITY_DRM_TOKENS = setOf(
        "integrity", "playintegrity", "safetynet", "attestation", "pairip", "tamper", "antitamper",
        "anticheat", "rootcheck", "rootbeer", "licensing", "licensechecker", "drm", "dexguard", "jiagu",
        "tersafe", "dexhelper", "signaturecheck", "checksignature"
    )

    private val NETWORK_PACKAGE_PREFIXES = listOf(
        "okhttp3", "retrofit2", "com.android.volley", "io.ktor", "io.grpc",
        "com.google.firebase.firestore", "com.google.firebase.database", "com.google.firebase.auth",
        "com.google.android.gms.games", "com.photon", "org.java_websocket"
    )
    private val DIRECT_AUTH_SYNC_PACKAGE_PREFIXES = listOf(
        "com.google.firebase.auth", "com.google.firebase.firestore", "com.google.firebase.database",
        "com.google.android.gms.games", "com.google.android.gms.auth", "com.photon", "io.grpc", "org.java_websocket"
    )
    private val BILLING_PACKAGE_PREFIXES = listOf(
        "com.android.billingclient", "com.google.android.gms.ads", "com.applovin",
        "com.ironsource", "com.unity3d.ads", "com.unity3d.services.purchasing", "com.revenuecat"
    )
    private val EXCLUDED_ACTIVITY_PREFIXES = listOf(
        "com.android.billingclient.", "com.applovin.", "com.ironsource.", "com.unity3d.ads.",
        "com.unity3d.services.", "com.google.android.gms.ads.", "com.google.android.gms.auth.",
        "com.google.android.gms.common.", "com.facebook.", "com.pairip.", "com.vungle.",
        "com.mbridge.", "com.bytedance.sdk.openadsdk.", "com.chartboost.", "com.inmobi.",
        "com.tapjoy.", "com.adcolony.", "io.bidmachine.", "com.fyber.", "com.pangle."
    )
    private val MAP_OR_SCENE_ASSET_HINTS = listOf(
        ".nav.json", "navmaps/", "navmap/", "tilemap", "worldmap"
    )
    private val INTEGRITY_PACKAGE_PREFIXES = listOf(
        "com.google.android.play.core.integrity", "com.google.android.gms.safetynet",
        "com.google.android.vending.licensing", "com.scottyab.rootbeer"
    )
    private val INTEGRITY_NATIVE_LIBS = setOf(
        "libpairipcore.so", "libdexhelper.so", "libjiagu.so", "libtersafe.so"
    )

    private data class CategoryRule(
        val category: ModdingCategory,
        val classTokens: Set<String>,
        val memberTokens: Set<String>,
        val assetTokens: Set<String> = emptySet(),
        val baseDifficulty: DifficultyLevel,
        val baseCrashRisk: RiskLevel,
        val requiresRenderThreadHint: Boolean = false
    )

    private val CATEGORY_RULES = listOf(
        CategoryRule(
            category = ModdingCategory.ITEMS_INVENTORY_CRAFTING,
            classTokens = setOf(
                "item", "items", "inventory", "bag", "backpack", "pouch", "craft", "crafting",
                "recipe", "recipes", "alchemy", "forge", "loot", "equipment", "equip", "weapon",
                "weapons", "armor", "potion", "potions", "scroll", "scrolls", "consumable", "stash"
            ),
            memberTokens = setOf(
                "inventory", "backpack", "belongings", "collect", "spawn", "craft", "recipe",
                "equip", "unequip", "additem", "giveitem", "dropitem", "quantity", "stack", "durability"
            ),
            assetTokens = setOf("item", "items", "recipe", "recipes", "craft", "loot", "drop", "equip"),
            baseDifficulty = DifficultyLevel.MEDIUM,
            baseCrashRisk = RiskLevel.MEDIUM,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.NON_PREMIUM_CURRENCY,
            classTokens = setOf("gold", "coin", "coins", "wallet", "economy", "currency", "resource", "resources", "treasury", "energy"),
            memberTokens = setOf("gold", "coin", "coins", "silver", "copper", "mana", "energy", "essence", "soul", "souls", "wood", "ore", "resource", "resources"),
            assetTokens = setOf("economy", "currency", "resource"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.LOW,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.LEVEL_EXP_STATS,
            classTokens = setOf("hero", "player", "character", "stats", "stat", "attribute", "attributes", "skill", "skills", "talent", "talents", "progression", "leveling"),
            memberTokens = setOf("exp", "experience", "earnexp", "lvl", "level", "levelup", "strength", "str", "dexterity", "agility", "intelligence", "attack", "defense", "stat", "stats", "skillpoints", "upgrade"),
            assetTokens = setOf("stats", "leveling", "progression", "skilltree", "talent", "attributes"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.LOW,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.HP_STAMINA_DIFFICULTY,
            classTokens = setOf("char", "actor", "health", "vitality", "hunger", "thirst", "stamina", "fatigue", "survival", "buff", "buffs", "difficulty", "challenge", "challenges"),
            memberTokens = setOf("hp", "ht", "maxhp", "health", "maxhealth", "heal", "stamina", "hunger", "thirst", "satiety", "fatigue", "sanity", "shield", "damage", "invulnerable", "difficulty", "challenges"),
            assetTokens = setOf("difficulty", "survival", "buff", "status"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.MEDIUM,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.GAME_SPEED,
            classTokens = setOf("game", "clock", "timer", "time", "scheduler", "simulation", "gameloop", "engine"),
            memberTokens = setOf("timescale", "gamespeed", "speed", "basespeed", "deltatime", "elapsed", "tick", "tickrate", "cooldown", "fastforward", "slowmo"),
            assetTokens = setOf("speed", "timing"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.LOW,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.CAMERA_RENDERING_FPS_GRAPHICS,
            classTokens = setOf("camera", "renderer", "render", "graphics", "shader", "shaders", "lighting", "light", "viewport", "particle", "particles", "postprocess", "display", "quality"),
            memberTokens = setOf("camera", "zoom", "fov", "fps", "framerate", "vsync", "brightness", "gamma", "resolution", "quality", "shader", "shadow", "bloom", "render", "antialiasing"),
            assetTokens = setOf("shader", "glsl", "frag", "vert", "graphics", "quality"),
            baseDifficulty = DifficultyLevel.MEDIUM,
            baseCrashRisk = RiskLevel.MEDIUM,
            requiresRenderThreadHint = true
        ),
        CategoryRule(
            category = ModdingCategory.CONTROLS_GAMEPAD,
            classTokens = setOf("input", "controller", "gamepad", "joystick", "keybind", "keybindings", "keymap", "controls", "touch", "gesture", "virtualpad", "dpad"),
            memberTokens = setOf("gamepad", "controller", "joystick", "keybind", "keymap", "dpad", "sensitivity", "input", "axis", "button", "vibration", "haptic"),
            assetTokens = setOf("keymap", "keybind", "gamepad", "controller", "input"),
            baseDifficulty = DifficultyLevel.MEDIUM,
            baseCrashRisk = RiskLevel.LOW
        ),
        CategoryRule(
            category = ModdingCategory.LOCAL_GAMEPLAY_CONFIG,
            classTokens = setOf("settings", "config", "configuration", "preferences", "prefs", "options", "balance", "constants", "save", "savedata", "profile"),
            memberTokens = setOf("settings", "config", "preferences", "prefs", "seed", "customseed", "save", "load", "balance", "option"),
            assetTokens = setOf("config", "settings", "balance", "data", "table", "constant", "lua", "json", "xml", "cfg", "ini", "yaml", "properties", "csv"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.LOW
        ),
        CategoryRule(
            category = ModdingCategory.UI_THEME_ACCESSIBILITY,
            classTokens = setOf("ui", "hud", "theme", "themes", "palette", "font", "fonts", "window", "windows", "dialog", "menu", "scene", "scenes", "accessibility", "locale", "language", "subtitle"),
            memberTokens = setOf("theme", "darkmode", "color", "palette", "font", "fontsize", "textsize", "scale", "uiscale", "opacity", "contrast", "accessibility", "subtitle", "caption", "locale", "language", "layout"),
            assetTokens = setOf("theme", "font", "ttf", "otf", "ui", "hud", "strings", "locale", "lang"),
            baseDifficulty = DifficultyLevel.LOW,
            baseCrashRisk = RiskLevel.LOW
        )
    )

    fun analyze(
        manifest: ManifestSummary,
        splits: List<ApkEntrySummary>,
        detectedEngines: List<String>,
        allDexPackages: List<String>,
        allAppClasses: List<AppClassSurface>,
        moddingSurface: ModdingSurfaceSummary?,
        notableConfigAssets: List<String>,
        sampleAssets: List<String>
    ): ModdingPotentialAnalysis {
        val hasInternet = manifest.permissions.any { it.equals("android.permission.INTERNET", ignoreCase = true) }
        val allNativeFileNames = splits.flatMap { it.nativeLibs }.map { it.substringAfterLast('/').lowercase(Locale.US) }.toSet()
        val allPackagesLower = allDexPackages.map { it.lowercase(Locale.US) }

        val networkStackDetected = allPackagesLower.any { pkg ->
            NETWORK_PACKAGE_PREFIXES.any { pref -> pkg.startsWith(pref) }
        }

        // 1. Collect strictly separated Excluded Systems (Billing/Monetization, Auth/Server, Integrity/DRM)
        val excludedSystems = detectExcludedSystems(
            manifest = manifest,
            splits = splits,
            allNativeFileNames = allNativeFileNames,
            allPackagesLower = allPackagesLower,
            allAppClasses = allAppClasses
        )

        val hasDirectAuthOrSyncEvidence = allPackagesLower.any { pkg ->
            DIRECT_AUTH_SYNC_PACKAGE_PREFIXES.any { pref -> pkg.startsWith(pref) }
        } || allAppClasses.any { cls ->
            tokenize(cls.className).any {
                it in setOf("auth", "oauth", "login", "signin", "signup", "multiplayer", "pvp", "matchmaking", "cloudsave", "sync")
            }
        }
        val hasIntegritySystem = excludedSystems.any { it.category == ExcludedSystemCategory.INTEGRITY_DRM }

        // Filter out ANY app class that touches billing/monetization/auth/integrity so it NEVER leaks into local candidates
        val localAppClasses = allAppClasses.filterNot { isExcludedClass(it) }
        val allCandidateAssets = (notableConfigAssets + sampleAssets).distinct()
            .filterNot { path ->
                val toks = tokenize(path)
                toks.any { it in BILLING_MONETIZATION_TOKENS || it in INTEGRITY_DRM_TOKENS }
            }

        // Determine engine & DEX readability characteristics (generic)
        val appOwnedCount = moddingSurface?.appOwnedClassCount ?: 0
        val readableRatio = if (moddingSurface != null && appOwnedCount > 0) {
            (moddingSurface.readableClassCount * 100) / appOwnedCount
        } else {
            0
        }
        val isNativeClosedEngine = detectedEngines.any {
            it.contains("IL2CPP", ignoreCase = true) ||
                it.contains("Unreal", ignoreCase = true) ||
                it.contains("Flutter", ignoreCase = true) ||
                it.contains("Godot", ignoreCase = true)
        }
        val isJvmReadable = appOwnedCount >= 15 && readableRatio >= 70 && !isNativeClosedEngine
        val isPartiallyObfuscated = appOwnedCount >= 15 && readableRatio in 35..69 && !isNativeClosedEngine

        val candidates = mutableListOf<ModdingCandidate>()
        for (rule in CATEGORY_RULES) {
            val evidence = LinkedHashSet<String>()
            var matchedClassHits = 0
            var matchedMemberHits = 0
            var matchedAssetHits = 0

            for (cls in localAppClasses) {
                val clsSimple = cls.className.substringAfterLast('.')
                val clsTokens = tokenize(clsSimple) + tokenize(cls.subpackage)
                val classMatches = clsTokens.any { it in rule.classTokens }
                val matchedFields = cls.fieldNames.filter { f ->
                    val ft = tokenize(f)
                    ft.any { it in rule.memberTokens } && ft.none { it in BILLING_MONETIZATION_TOKENS }
                }
                val matchedMethods = cls.methodNames.filter { m ->
                    val mt = tokenize(m)
                    mt.any { it in rule.memberTokens } && mt.none { it in BILLING_MONETIZATION_TOKENS }
                }

                // Require either class-name match OR >=2 member matches (or 1 strong member match when category is specific)
                val strongHit = classMatches || (matchedFields.size + matchedMethods.size >= 2) ||
                    (rule.category == ModdingCategory.GAME_SPEED && (matchedFields.isNotEmpty() || matchedMethods.isNotEmpty()))
                if (strongHit) {
                    matchedClassHits++
                    matchedMemberHits += matchedFields.size + matchedMethods.size
                    if (evidence.size < 6) {
                        val memberSummary = buildList {
                            if (matchedFields.isNotEmpty()) add("fields: ${matchedFields.take(4).joinToString(", ")}")
                            if (matchedMethods.isNotEmpty()) add("methods: ${matchedMethods.take(4).joinToString(", ")}")
                        }.joinToString(" | ")
                        val label = if (memberSummary.isNotEmpty()) {
                            "${cls.className} ($memberSummary)"
                        } else {
                            cls.className
                        }
                        evidence += label
                    }
                }
            }

            if (rule.assetTokens.isNotEmpty()) {
                val isStatOrGameplayCategory = rule.category != ModdingCategory.LOCAL_GAMEPLAY_CONFIG &&
                    rule.category != ModdingCategory.UI_THEME_ACCESSIBILITY
                for (asset in allCandidateAssets) {
                    val lowerPath = asset.lowercase(Locale.US)
                    if (isStatOrGameplayCategory && MAP_OR_SCENE_ASSET_HINTS.any { lowerPath.contains(it) }) {
                        continue
                    }
                    val toks = tokenize(asset)
                    if (toks.any { it in rule.assetTokens }) {
                        matchedAssetHits++
                        if (evidence.size < 8) {
                            evidence += "asset: $asset"
                        }
                    }
                }
            }

            // Fallback for UI/Accessibility: strictly filter out billing, ad, auth, and protection Activities!
            if (rule.category == ModdingCategory.UI_THEME_ACCESSIBILITY && evidence.isEmpty() && manifest.activities.isNotEmpty()) {
                val nsPrefix = DexQuickInspector.resolveAppNamespacePrefix(manifest.packageName)
                val cleanActivities = manifest.activities
                    .filterNot { isExcludedActivity(it) }
                    .sortedWith(
                        compareByDescending<String> { act ->
                            when {
                                nsPrefix.isNotEmpty() && act.startsWith(nsPrefix) -> 3
                                act.contains("UnityPlayer", ignoreCase = true) || act.contains("MainActivity", ignoreCase = true) -> 2
                                else -> 1
                            }
                        }.thenBy { it }
                    )
                for (act in cleanActivities.take(3)) {
                    evidence += "manifest activity: $act"
                }
            }

            if (evidence.isEmpty()) continue

            val difficulty = adjustDifficulty(rule.baseDifficulty, isJvmReadable, isPartiallyObfuscated, isNativeClosedEngine, matchedAssetHits > 0)
            val crashRisk = adjustCrashRisk(rule.baseCrashRisk, isJvmReadable, isNativeClosedEngine, hasIntegritySystem)
            val confidence = computeConfidence(matchedClassHits, matchedMemberHits, matchedAssetHits, isJvmReadable, isNativeClosedEngine)
            val locality = computeLocality(
                category = rule.category,
                hasInternet = hasInternet,
                networkStackDetected = networkStackDetected,
                hasDirectAuthOrSyncEvidence = hasDirectAuthOrSyncEvidence
            )
            val feasibility = computeFeasibility(
                isJvmReadable = isJvmReadable,
                isPartiallyObfuscated = isPartiallyObfuscated,
                isNativeClosedEngine = isNativeClosedEngine,
                hasConfigAssets = matchedAssetHits > 0,
                hasIntegritySystem = hasIntegritySystem
            )
            val notes = buildCandidateNotes(
                rule = rule,
                detectedEngines = detectedEngines,
                locality = locality,
                hasIntegritySystem = hasIntegritySystem,
                assetOnlyHit = (matchedClassHits == 0 && matchedAssetHits > 0)
            )

            candidates += ModdingCandidate(
                category = rule.category,
                evidence = evidence.toList(),
                supportedPathFeasibility = feasibility,
                difficulty = difficulty,
                crashRisk = crashRisk,
                confidence = confidence,
                localityStatus = locality,
                notes = notes
            )
        }

        return ModdingPotentialAnalysis(
            runtimeVerified = false,
            staticDisclaimer = STATIC_DISCLAIMER,
            hasInternetPermission = hasInternet,
            networkStackDetected = networkStackDetected,
            candidates = candidates,
            excludedSystems = excludedSystems
        )
    }

    private fun detectExcludedSystems(
        manifest: ManifestSummary,
        splits: List<ApkEntrySummary>,
        allNativeFileNames: Set<String>,
        allPackagesLower: List<String>,
        allAppClasses: List<AppClassSurface>
    ): List<ExcludedSystemFinding> {
        val out = mutableListOf<ExcludedSystemFinding>()

        // 1. Monetization & Billing
        val billingEv = LinkedHashSet<String>()
        manifest.permissions.filter {
            it.contains("BILLING", ignoreCase = true) || it.contains("AD_ID", ignoreCase = true)
        }.forEach { billingEv += "permission: $it" }
        allPackagesLower.filter { pkg -> BILLING_PACKAGE_PREFIXES.any { pkg.startsWith(it) } }
            .take(5).forEach { billingEv += "package: $it" }
        allAppClasses.filter { cls ->
            val toks = tokenize(cls.className) + cls.fieldNames.flatMap { tokenize(it) } + cls.methodNames.flatMap { tokenize(it) }
            toks.any { it in BILLING_MONETIZATION_TOKENS }
        }.take(5).forEach { billingEv += "class: ${it.className}" }
        if (billingEv.isNotEmpty()) {
            out += ExcludedSystemFinding(
                category = ExcludedSystemCategory.MONETIZATION_BILLING,
                evidence = billingEv.toList(),
                separationNote = "Dipisahkan secara tegas dari kandidat gameplay lokal; Asa Forge menolak manipulasi pembelian/IAP/monetisasi."
            )
        }

        // 2. Authentication & Server/Account
        val authEv = LinkedHashSet<String>()
        manifest.permissions.filter {
            it.equals("android.permission.INTERNET", ignoreCase = true) ||
                it.contains("GET_ACCOUNTS", ignoreCase = true)
        }.forEach { authEv += "permission: $it" }
        allPackagesLower.filter { pkg -> NETWORK_PACKAGE_PREFIXES.any { pkg.startsWith(it) } }
            .take(5).forEach { authEv += "package: $it" }
        allAppClasses.filter { cls ->
            val toks = tokenize(cls.className)
            toks.any { it in AUTH_SERVER_TOKENS }
        }.take(5).forEach { authEv += "class: ${it.className}" }
        if (authEv.isNotEmpty()) {
            out += ExcludedSystemFinding(
                category = ExcludedSystemCategory.AUTHENTICATION_SERVER,
                evidence = authEv.toList(),
                separationNote = "Dipisahkan dari kandidat lokal; fitur yang bergantung pada autentikasi/server tidak menjadi target modifikasi Asa Forge."
            )
        }

        // 3. Integrity & DRM
        val drmEv = LinkedHashSet<String>()
        manifest.permissions.filter { it.contains("CHECK_LICENSE", ignoreCase = true) }
            .forEach { drmEv += "permission: $it" }
        allNativeFileNames.filter { it in INTEGRITY_NATIVE_LIBS }
            .forEach { drmEv += "native lib: $it" }
        splits.flatMap { it.nativeLibInfos }
            .filter { it.signatureCheckHints.isNotEmpty() }
            .groupBy { it.path.substringAfterLast('/') }
            .forEach { (libName, libs) ->
                val hints = libs.flatMap { it.signatureCheckHints }.distinct().take(4)
                drmEv += "native signature-check hint ($libName): ${hints.joinToString(", ")}"
            }
        allPackagesLower.filter { pkg -> INTEGRITY_PACKAGE_PREFIXES.any { pkg.startsWith(it) } }
            .take(5).forEach { drmEv += "package: $it" }
        allAppClasses.filter { cls ->
            val toks = tokenize(cls.className) + cls.methodNames.flatMap { tokenize(it) }
            toks.any { it in INTEGRITY_DRM_TOKENS }
        }.take(5).forEach { drmEv += "class: ${it.className}" }
        if (drmEv.isNotEmpty()) {
            out += ExcludedSystemFinding(
                category = ExcludedSystemCategory.INTEGRITY_DRM,
                evidence = drmEv.toList(),
                separationNote = "Indikasi statis proteksi integritas/DRM (dampak runtime tidak diuji secara statis); Asa Forge tidak melewati proteksi integritas."
            )
        }

        return out
    }

    private fun isExcludedActivity(activityName: String): Boolean {
        val lower = activityName.lowercase(Locale.US)
        if (EXCLUDED_ACTIVITY_PREFIXES.any { lower.startsWith(it) }) return true
        val toks = tokenize(activityName)
        return toks.any {
            it in BILLING_MONETIZATION_TOKENS || it in INTEGRITY_DRM_TOKENS ||
                it in setOf("adactivity", "adview", "ads", "billing", "purchase", "auth", "oauth", "login", "signin", "pairip")
        }
    }

    private fun isExcludedClass(cls: AppClassSurface): Boolean {
        val classToks = tokenize(cls.className)
        return classToks.any {
            it in BILLING_MONETIZATION_TOKENS || it in INTEGRITY_DRM_TOKENS ||
                it in setOf("auth", "oauth", "login", "signin", "signup", "jwt", "multiplayer", "pvp", "matchmaking")
        }
    }

    private fun adjustDifficulty(
        base: DifficultyLevel,
        isJvmReadable: Boolean,
        isPartiallyObfuscated: Boolean,
        isNativeClosedEngine: Boolean,
        hasConfigAssets: Boolean
    ): DifficultyLevel = when {
        isNativeClosedEngine && !hasConfigAssets -> DifficultyLevel.HIGH
        isJvmReadable -> base
        isPartiallyObfuscated -> if (base == DifficultyLevel.LOW) DifficultyLevel.MEDIUM else DifficultyLevel.HIGH
        else -> if (hasConfigAssets && base == DifficultyLevel.LOW) DifficultyLevel.MEDIUM else DifficultyLevel.HIGH
    }

    private fun adjustCrashRisk(
        base: RiskLevel,
        isJvmReadable: Boolean,
        isNativeClosedEngine: Boolean,
        hasIntegritySystem: Boolean
    ): RiskLevel = when {
        isNativeClosedEngine -> RiskLevel.HIGH
        hasIntegritySystem && base == RiskLevel.LOW -> RiskLevel.MEDIUM
        !isJvmReadable && base == RiskLevel.LOW -> RiskLevel.MEDIUM
        else -> base
    }

    private fun computeConfidence(
        classHits: Int,
        memberHits: Int,
        assetHits: Int,
        isJvmReadable: Boolean,
        isNativeClosedEngine: Boolean
    ): ConfidenceLevel = when {
        isNativeClosedEngine && assetHits == 0 -> ConfidenceLevel.LOW
        isJvmReadable && (classHits >= 2 && memberHits >= 3) -> ConfidenceLevel.HIGH
        (classHits >= 1 && memberHits >= 1) || assetHits >= 2 -> ConfidenceLevel.MEDIUM
        else -> ConfidenceLevel.LOW
    }

    private fun computeLocality(
        category: ModdingCategory,
        hasInternet: Boolean,
        networkStackDetected: Boolean,
        hasDirectAuthOrSyncEvidence: Boolean
    ): LocalityStatus {
        val inherentlyClientSide = category in setOf(
            ModdingCategory.CAMERA_RENDERING_FPS_GRAPHICS,
            ModdingCategory.CONTROLS_GAMEPAD,
            ModdingCategory.UI_THEME_ACCESSIBILITY
        )
        if (!hasInternet && !networkStackDetected) return LocalityStatus.LIKELY_LOCAL
        if (inherentlyClientSide) return LocalityStatus.LIKELY_LOCAL
        if (hasDirectAuthOrSyncEvidence) {
            return if (category in setOf(
                    ModdingCategory.NON_PREMIUM_CURRENCY,
                    ModdingCategory.ITEMS_INVENTORY_CRAFTING,
                    ModdingCategory.LEVEL_EXP_STATS
                )
            ) {
                LocalityStatus.SERVER_DEPENDENT
            } else {
                LocalityStatus.UNKNOWN
            }
        }
        return LocalityStatus.UNKNOWN
    }

    private fun computeFeasibility(
        isJvmReadable: Boolean,
        isPartiallyObfuscated: Boolean,
        isNativeClosedEngine: Boolean,
        hasConfigAssets: Boolean,
        hasIntegritySystem: Boolean
    ): String = when {
        isNativeClosedEngine && hasConfigAssets ->
            "Terbatas — engine native/terkompilasi; hanya aset/konfigurasi lokal yang terlihat statis (perlu uji runtime)"
        isNativeClosedEngine ->
            "Rendah — logika berada di binary engine native/terkompilasi (tidak langsung tersedia lewat hook JVM standar)"
        isJvmReadable && !hasIntegritySystem ->
            "Tinggi (kandidat kuat) — class & simbol JVM/DEX terbaca via AppComponentFactory (tetap perlu uji runtime)"
        isJvmReadable && hasIntegritySystem ->
            "Sedang — class JVM/DEX terbaca, tetapi terdapat indikasi statis sistem integritas (perlu verifikasi otorisasi & runtime)"
        isPartiallyObfuscated ->
            "Sedang — sebagian simbol JVM/DEX ter-obfuscate (perlu pemetaan manual & uji runtime)"
        else ->
            "Rendah — simbol DEX sangat ter-obfuscate atau minimal (perlu analisis lanjut & uji runtime)"
    }

    private fun buildCandidateNotes(
        rule: CategoryRule,
        detectedEngines: List<String>,
        locality: LocalityStatus,
        hasIntegritySystem: Boolean,
        assetOnlyHit: Boolean
    ): String {
        val parts = mutableListOf<String>()
        if (rule.requiresRenderThreadHint && detectedEngines.any { it.contains("libGDX", ignoreCase = true) }) {
            parts += "Mutasi state disarankan pada render/game thread."
        }
        if (assetOnlyHit && rule.category == ModdingCategory.LOCAL_GAMEPLAY_CONFIG) {
            parts += "Aset AFMOD ditempatkan di namespace modul (assets/asaforge/modules/<id>/), bukan menimpa file bawaan assets/ APK."
        }
        if (locality == LocalityStatus.SERVER_DEPENDENT) {
            parts += "Terdeteksi bukti statis autentikasi/sync/multiplayer; nilai mungkin divalidasi server."
        } else if (locality == LocalityStatus.UNKNOWN) {
            parts += "Aplikasi memiliki izin/stack jaringan; lokasi penyimpanan atau validasi belum terbukti tanpa uji runtime."
        }
        if (hasIntegritySystem) {
            parts += "Terdapat indikasi statis proteksi integritas (non-blokir; dampak runtime belum diuji)."
        }
        return parts.joinToString(" ").ifEmpty { "Kandidat berdasarkan bukti statis; perlu verifikasi runtime." }
    }

    /**
     * Splits CamelCase, snake_case, dotted packages, and paths into lowercase tokens
     * so short tokens ("hp", "str", "xp", "ui") never falsely match substrings.
     */
    internal fun tokenize(raw: String): Set<String> {
        if (raw.isBlank()) return emptySet()
        val spaced = raw
            .replace(Regex("([a-z0-9])([A-Z])"), "$1 $2")
            .replace(Regex("([A-Z]+)([A-Z][a-z])"), "$1 $2")
        val tokens = LinkedHashSet<String>()
        for (part in spaced.split(Regex("[^a-zA-Z0-9]+"))) {
            if (part.isNotEmpty()) {
                tokens += part.lowercase(Locale.US)
            }
        }
        // Also include joined lowercase identifier for compound terms like "timescale", "gamespeed", "keybind"
        val compact = raw.substringAfterLast('.').substringAfterLast('/').replace("_", "").lowercase(Locale.US)
        if (compact.isNotEmpty()) tokens += compact
        return tokens
    }
}
