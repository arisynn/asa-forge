/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core

import com.asaforge.core.inspector.ApkInspectionReportExporter
import com.asaforge.core.inspector.ApkInspector
import com.asaforge.core.inspector.DexQuickInspector
import com.asaforge.core.inspector.InspectionExportFormat
import com.asaforge.core.inspector.IntegritySignalScanner
import com.asaforge.core.inspector.ModdingPotentialAnalyzer
import com.asaforge.core.model.ApkEntrySummary
import com.asaforge.core.model.ApkInspectionReport
import com.asaforge.core.model.AppClassSurface
import com.asaforge.core.model.DexFileSummary
import com.asaforge.core.model.DexPackageCount
import com.asaforge.core.model.ExcludedSystemCategory
import com.asaforge.core.model.LocalityStatus
import com.asaforge.core.model.ManifestSummary
import com.asaforge.core.model.ModdingCategory
import com.asaforge.core.model.ModdingSurfaceSummary
import com.asaforge.core.model.NativeLibInfo
import com.asaforge.core.model.SigningInfoSummary
import com.asaforge.guard.policy.EvidenceStage
import com.asaforge.guard.policy.SignalConfidence
import com.asaforge.guard.policy.TargetEligibilityEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

class ApkInspectionReportExporterTest {

    @Test
    fun elf16KbAlignmentDetectsAlignedAndUnalignedElf64() {
        val aligned = buildMinimalElf64(ptLoadAlign = 16384L)
        val unaligned = buildMinimalElf64(ptLoadAlign = 4096L)

        val (isElf64A, isAlignedA) = DexQuickInspector.inspectElf16KbAlignment(ByteArrayInputStream(aligned))
        assertTrue(isElf64A)
        assertEquals(true, isAlignedA)

        val (isElf64B, isAlignedB) = DexQuickInspector.inspectElf16KbAlignment(ByteArrayInputStream(unaligned))
        assertTrue(isElf64B)
        assertEquals(false, isAlignedB)
    }

    @Test
    fun dexQuickInspectorExtractsGenericModdingSurfaceClassesFieldsAndMethods() {
        val dexBytes = buildMinimalDexWithMembers(
            version = "039",
            classDescriptors = listOf(
                "Lcom/example/rpg/actors/Hero;",
                "Lcom/example/rpg/WorldState;",
                "Lcom/badlogic/gdx/Game;"
            ),
            fields = listOf(
                0 to "healthPoints",
                0 to "strength",
                1 to "goldCount"
            ),
            methods = listOf(
                0 to "healFull",
                0 to "earnExp",
                1 to "spawnItem",
                2 to "runOnRenderThread"
            )
        )
        val parsed = DexQuickInspector.inspectDex(
            splitFileName = "base.apk",
            entryName = "classes.dex",
            dexBytes = dexBytes,
            appPackageName = "com.example.rpg"
        )
        assertNotNull(parsed)
        assertEquals("039", parsed!!.summary.dexVersion)
        assertEquals(3, parsed.summary.classDefCount)
        assertEquals(2, parsed.appOwnedClassCount)
        assertEquals(2, parsed.readableClassCount)
        assertEquals(0, parsed.obfuscatedClassCount)

        val surface = DexQuickInspector.buildModdingSurface(
            appPackageName = "com.example.rpg",
            dexResults = listOf(parsed),
            assetExtensionCounts = mapOf(".json" to 4, ".png" to 12),
            notableConfigAssets = listOf("assets/balance/items.json")
        )
        assertTrue(surface.readabilityStatus.contains("Permukaan JVM minimal"))
        assertTrue(surface.readabilityStatus.contains("100% readable"))
        val heroCls = surface.notableClasses.firstOrNull { it.className == "com.example.rpg.actors.Hero" }
        assertNotNull(heroCls)
        assertTrue(heroCls!!.fieldNames.contains("healthPoints"))
        assertTrue(heroCls.fieldNames.contains("strength"))
        assertTrue(heroCls.methodNames.contains("healFull"))
        assertTrue(heroCls.methodNames.contains("earnExp"))
        assertTrue(surface.notableClasses.none { it.className.startsWith("com.badlogic.") })
    }

    @Test
    fun exporterGeneratesMarkdownAndPlainTextWithGenericModdingSurface() {
        val report = ApkInspectionReport(
            manifest = ManifestSummary(
                packageName = "com.example.rpg",
                versionName = "2.1.0",
                versionCode = 210L,
                minSdk = 24,
                targetSdk = 35,
                appComponentFactory = "androidx.core.app.CoreComponentFactory",
                splitName = null,
                debuggable = false,
                applicationClassName = "com.example.rpg.App",
                extractNativeLibs = false,
                permissions = listOf("android.permission.VIBRATE"),
                activities = listOf("com.example.rpg.MainActivity")
            ),
            splits = listOf(
                ApkEntrySummary(
                    file = File("base.apk"),
                    fileName = "base.apk",
                    sizeBytes = 10_485_760L,
                    sha256 = "a".repeat(64),
                    isBase = true,
                    splitName = null,
                    dexEntries = listOf("classes.dex"),
                    nativeLibs = listOf("lib/arm64-v8a/libgdx.so"),
                    abis = setOf("arm64-v8a"),
                    hasAsaRuntimeConfig = false,
                    totalEntryCount = 420,
                    assetEntryCount = 45,
                    sampleAssetPaths = listOf("assets/balance/items.json"),
                    nativeLibInfos = listOf(
                        NativeLibInfo(
                            path = "lib/arm64-v8a/libgdx.so",
                            abi = "arm64-v8a",
                            sizeBytes = 655_360L,
                            compressed = false,
                            elf64 = true,
                            elfLoad16KbAligned = true
                        )
                    )
                )
            ),
            signing = SigningInfoSummary(
                verified = true,
                v1Scheme = false,
                v2Scheme = true,
                v3Scheme = true,
                signerSubjectDn = "CN=Example Dev",
                signerCertSha256 = "AA:BB:CC:DD",
                errors = emptyList()
            ),
            allAbis = setOf("arm64-v8a"),
            totalSizeBytes = 10_485_760L,
            hasAsaRuntimeConfig = false,
            deployedModuleIds = emptyList(),
            detectedEngines = listOf("libGDX"),
            dexSummaries = listOf(
                DexFileSummary("base.apk", "classes.dex", 2_097_152L, "039", 820, 9100, 14200)
            ),
            topDexPackages = listOf(DexPackageCount("com.example.rpg", 510)),
            moddingSurface = ModdingSurfaceSummary(
                appNamespacePrefix = "com.example",
                appOwnedClassCount = 510,
                readableClassCount = 505,
                obfuscatedClassCount = 5,
                readabilityStatus = "Readable / Unobfuscated (99%)",
                subpackageCounts = listOf(DexPackageCount("actors", 42)),
                notableClasses = listOf(
                    AppClassSurface(
                        className = "com.example.rpg.actors.Hero",
                        subpackage = "actors",
                        fieldNames = listOf("healthPoints", "strength"),
                        methodNames = listOf("healFull", "earnExp")
                    )
                ),
                assetExtensionCounts = mapOf(".json" to 5),
                notableConfigAssets = listOf("assets/balance/items.json")
            )
        )

        val signals = IntegritySignalScanner.scan(report)
        val eval = TargetEligibilityEvaluator.evaluate(
            packageName = report.manifest.packageName,
            targetVersionCode = report.manifest.versionCode,
            targetAbis = report.allAbis,
            descriptor = null,
            detectedSignals = signals
        )

        assertEquals("com.example.rpg_v2.1.0_inspect.md", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.MARKDOWN))
        assertEquals("com.example.rpg_v2.1.0_inspect.txt", ApkInspectionReportExporter.defaultFileName(report, InspectionExportFormat.TEXT))

        val md = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.MARKDOWN,
            displayName = "Example RPG",
            report = report,
            evaluation = eval,
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(md.contains("## 4. Permukaan Mod & Struktur Class Aplikasi (Generic)"))
        assertTrue(md.contains("Readable / Unobfuscated (99%)"))
        assertTrue(md.contains("`com.example.rpg.actors.Hero`"))
        assertTrue(md.contains("`healthPoints`"))
        assertTrue(md.contains("`healFull`"))
        assertTrue(md.contains("assets/balance/items.json"))
        assertTrue(md.contains("OK (16 KB)"))

        val txt = ApkInspectionReportExporter.format(
            format = InspectionExportFormat.TEXT,
            displayName = "Example RPG",
            report = report,
            evaluation = eval,
            exportedAtUtc = "2026-12-07 05:00:00 UTC"
        )
        assertTrue(txt.contains("[4] PERMUKAAN MOD & STRUKTUR CLASS APLIKASI (GENERIC)"))
        assertTrue(txt.contains("com.example.rpg.actors.Hero [actors]"))
        assertTrue(txt.contains("16KB=OK"))
        assertFalse(txt.contains("100% Offline"))
    }

    @Test
    fun moddingPotentialAnalyzerIdentifiesAllNineCategoriesAndStrictlySeparatesExcludedSystems() {
        val manifest = ManifestSummary(
            packageName = "com.example.adventure",
            versionName = "1.5.0",
            versionCode = 150L,
            minSdk = 24,
            targetSdk = 35,
            appComponentFactory = "androidx.core.app.CoreComponentFactory",
            splitName = null,
            debuggable = false,
            permissions = listOf(
                "android.permission.INTERNET",
                "com.android.vending.BILLING"
            ),
            activities = listOf("com.example.adventure.MainActivity")
        )
        val split = ApkEntrySummary(
            file = File("base.apk"),
            fileName = "base.apk",
            sizeBytes = 5_000_000L,
            sha256 = "b".repeat(64),
            isBase = true,
            splitName = null,
            dexEntries = listOf("classes.dex"),
            nativeLibs = listOf("lib/arm64-v8a/libgdx.so", "lib/arm64-v8a/libpairipcore.so"),
            abis = setOf("arm64-v8a"),
            hasAsaRuntimeConfig = false
        )
        val appClasses = listOf(
            AppClassSurface("com.example.adventure.items.InventoryManager", "items", listOf("backpack", "recipes"), listOf("craftItem", "addItem")),
            AppClassSurface("com.example.adventure.WorldEconomy", "(root)", listOf("gold", "energy"), listOf("addGold")),
            AppClassSurface("com.example.adventure.actors.Hero", "actors", listOf("exp", "lvl", "STR"), listOf("earnExp", "levelUp")),
            AppClassSurface("com.example.adventure.actors.Vitality", "actors", listOf("HP", "HT", "stamina", "hunger"), listOf("heal", "damage")),
            AppClassSurface("com.example.adventure.GameClock", "(root)", listOf("timeScale", "baseSpeed"), listOf("setGameSpeed")),
            AppClassSurface("com.example.adventure.render.CameraController", "render", listOf("zoom", "fps", "brightness"), listOf("setResolution")),
            AppClassSurface("com.example.adventure.input.GamepadMapper", "input", listOf("sensitivity", "keybind"), listOf("onGamepadButton")),
            AppClassSurface("com.example.adventure.LocalSettings", "(root)", listOf("prefs", "customSeed"), listOf("saveConfig")),
            AppClassSurface("com.example.adventure.ui.ThemeManager", "ui", listOf("darkMode", "fontSize", "uiScale"), listOf("applyTheme")),
            // Excluded systems that MUST NEVER leak into local gameplay candidates:
            AppClassSurface("com.example.adventure.shop.BillingPurchaseManager", "shop", listOf("skuDetails", "goldPackPrice"), listOf("launchBillingFlow")),
            AppClassSurface("com.example.adventure.net.AuthLoginClient", "net", listOf("accessToken"), listOf("signInWithOAuth")),
            AppClassSurface("com.example.adventure.security.SignatureIntegrityCheck", "security", listOf("expectedHash"), listOf("verifySignatureCheck"))
        )
        val surface = ModdingSurfaceSummary(
            appNamespacePrefix = "com.example",
            appOwnedClassCount = 25,
            readableClassCount = 25,
            obfuscatedClassCount = 0,
            readabilityStatus = "Readable / Unobfuscated (100%)",
            subpackageCounts = emptyList(),
            notableClasses = appClasses,
            assetExtensionCounts = mapOf(".json" to 3),
            notableConfigAssets = listOf("assets/config/gameplay_balance.json")
        )

        val analysis = ModdingPotentialAnalyzer.analyze(
            manifest = manifest,
            splits = listOf(split),
            detectedEngines = listOf("libGDX"),
            allDexPackages = listOf("com.example.adventure", "com.android.billingclient", "okhttp3", "com.google.android.play.core.integrity"),
            allAppClasses = appClasses,
            moddingSurface = surface,
            notableConfigAssets = listOf("assets/config/gameplay_balance.json"),
            sampleAssets = listOf("assets/config/gameplay_balance.json")
        )

        assertFalse("Static analysis must NEVER claim runtimeVerified=true", analysis.runtimeVerified)
        assertTrue(analysis.staticDisclaimer.contains("BUKAN bukti pasti"))
        assertEquals(9, analysis.candidates.size)
        for (cat in ModdingCategory.values()) {
            assertTrue("Expected candidate for $cat", analysis.candidates.any { it.category == cat })
        }

        // Verify strict separation: ZERO billing/auth/integrity classes leaked into local candidates
        val allCandidateEvidence = analysis.candidates.flatMap { it.evidence }.joinToString("\n")
        assertFalse(allCandidateEvidence.contains("BillingPurchaseManager"))
        assertFalse(allCandidateEvidence.contains("AuthLoginClient"))
        assertFalse(allCandidateEvidence.contains("SignatureIntegrityCheck"))

        // Verify excludedSystems captures all 3 separated categories
        assertTrue(analysis.excludedSystems.any { it.category == ExcludedSystemCategory.MONETIZATION_BILLING })
        assertTrue(analysis.excludedSystems.any { it.category == ExcludedSystemCategory.AUTHENTICATION_SERVER })
        assertTrue(analysis.excludedSystems.any { it.category == ExcludedSystemCategory.INTEGRITY_DRM })

        // Currency/Items/EXP must be SERVER_DEPENDENT when auth + network stack are detected
        val currencyCand = analysis.candidates.first { it.category == ModdingCategory.NON_PREMIUM_CURRENCY }
        assertEquals(LocalityStatus.SERVER_DEPENDENT, currencyCand.localityStatus)

        // Client-side UI/Camera/Controls remain LIKELY_LOCAL
        val uiCand = analysis.candidates.first { it.category == ModdingCategory.UI_THEME_ACCESSIBILITY }
        assertEquals(LocalityStatus.LIKELY_LOCAL, uiCand.localityStatus)

        // Verify tokenize avoids substring false positives ("String" != "str", "http" != "hp", "export" != "xp")
        assertFalse("str" in ModdingPotentialAnalyzer.tokenize("StringBuilder"))
        assertFalse("hp" in ModdingPotentialAnalyzer.tokenize("httpClient"))
        assertFalse("xp" in ModdingPotentialAnalyzer.tokenize("exportReport"))

        // Verify full export into both Markdown and Plain Text
        val fullReport = ApkInspectionReport(
            manifest = manifest,
            splits = listOf(split),
            signing = SigningInfoSummary(true, false, true, true, "CN=Dev", "AA:BB", emptyList()),
            allAbis = setOf("arm64-v8a"),
            totalSizeBytes = 5_000_000L,
            hasAsaRuntimeConfig = false,
            deployedModuleIds = emptyList(),
            detectedEngines = listOf("libGDX"),
            moddingSurface = surface,
            moddingPotential = analysis
        )
        val mdOut = ApkInspectionReportExporter.format(InspectionExportFormat.MARKDOWN, "Adventure", fullReport)
        assertTrue(mdOut.contains("## 3. Analisis Potensi Mod (Statis • Read-Only)"))
        assertTrue(mdOut.contains("### Sistem Terpisah (Di Luar Kandidat Gameplay Lokal)"))
        assertTrue(mdOut.contains("BillingPurchaseManager"))

        val txtOut = ApkInspectionReportExporter.format(InspectionExportFormat.TEXT, "Adventure", fullReport)
        assertTrue(txtOut.contains("[3] ANALISIS POTENSI MOD (STATIS • READ-ONLY)"))
        assertTrue(txtOut.contains("Sistem Terpisah (Pembelian, Autentikasi, Monetisasi & Proteksi Integritas):"))
    }

    @Test
    fun unityIl2CppWithBillingAdsAndNavMapAvoidsAllFalsePositives() {
        val manifest = ManifestSummary(
            packageName = "com.example.il2cppgame",
            versionName = "1.88.0",
            versionCode = 674L,
            minSdk = 32,
            targetSdk = 36,
            appComponentFactory = "androidx.core.app.CoreComponentFactory",
            splitName = null,
            debuggable = false,
            applicationClassName = "com.pairip.application.Application",
            permissions = listOf(
                "android.permission.INTERNET",
                "com.android.vending.BILLING",
                "com.android.vending.CHECK_LICENSE"
            ),
            activities = listOf(
                "com.android.billingclient.api.ProxyBillingActivity",
                "com.android.billingclient.api.ProxyBillingActivityV2",
                "com.applovin.adview.AppLovinFullscreenActivity",
                "com.unity3d.player.UnityPlayerActivity"
            )
        )
        val split = ApkEntrySummary(
            file = File("base.apk"),
            fileName = "base.apk",
            sizeBytes = 200_000_000L,
            sha256 = "c".repeat(64),
            isBase = true,
            splitName = null,
            dexEntries = listOf("classes.dex"),
            nativeLibs = listOf("lib/arm64-v8a/libil2cpp.so", "lib/arm64-v8a/libpairipcore.so"),
            abis = setOf("arm64-v8a"),
            hasAsaRuntimeConfig = false
        )
        val wrapperClasses = listOf(
            AppClassSurface("com.example.il2cppgame.anrfix.UnityANRFix", "anrfix", listOf("isInitialized"), listOf("initialize"))
        )
        val surface = ModdingSurfaceSummary(
            appNamespacePrefix = "com.example",
            appOwnedClassCount = 3,
            readableClassCount = 3,
            obfuscatedClassCount = 0,
            readabilityStatus = "Permukaan JVM minimal (3 class; 100% readable — logika utama kemungkinan di binary native/engine)",
            subpackageCounts = listOf(DexPackageCount("anrfix", 3)),
            notableClasses = wrapperClasses,
            assetExtensionCounts = mapOf(".json" to 102),
            notableConfigAssets = listOf(
                "assets/NavMaps/HiddenObject_RumahPlayer.nav.json",
                "assets/NavMaps/BeachFront.nav.json"
            )
        )

        val analysis = ModdingPotentialAnalyzer.analyze(
            manifest = manifest,
            splits = listOf(split),
            detectedEngines = listOf("Unity (IL2CPP)"),
            allDexPackages = listOf("com.example.il2cppgame", "okhttp3", "com.applovin.impl"),
            allAppClasses = wrapperClasses,
            moddingSurface = surface,
            notableConfigAssets = surface.notableConfigAssets,
            sampleAssets = surface.notableConfigAssets
        )

        // 1. Map asset with "Player" in filename must NOT trigger LEVEL_EXP_STATS
        assertFalse(analysis.candidates.any { it.category == ModdingCategory.LEVEL_EXP_STATS })

        // 2. UI fallback must filter out ProxyBillingActivity & AppLovinFullscreenActivity and pick UnityPlayerActivity
        val uiCand = analysis.candidates.firstOrNull { it.category == ModdingCategory.UI_THEME_ACCESSIBILITY }
        assertNotNull(uiCand)
        val uiEvidence = uiCand!!.evidence.joinToString("\n")
        assertFalse(uiEvidence.contains("ProxyBillingActivity"))
        assertFalse(uiEvidence.contains("AppLovinFullscreenActivity"))
        assertTrue(uiEvidence.contains("UnityPlayerActivity"))

        // 3. LOCAL_GAMEPLAY_CONFIG from assets alone must note AFMOD namespace & UNKNOWN locality (not SERVER_DEPENDENT)
        val cfgCand = analysis.candidates.firstOrNull { it.category == ModdingCategory.LOCAL_GAMEPLAY_CONFIG }
        assertNotNull(cfgCand)
        assertEquals(LocalityStatus.UNKNOWN, cfgCand!!.localityStatus)
        assertTrue(cfgCand.notes.contains("namespace modul"))
    }

    private fun buildMinimalElf64(ptLoadAlign: Long): ByteArray {
        val buf = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0, 0x7F.toByte())
        buf.put(1, 'E'.code.toByte())
        buf.put(2, 'L'.code.toByte())
        buf.put(3, 'F'.code.toByte())
        buf.put(4, 2.toByte())
        buf.put(5, 1.toByte())
        buf.putLong(32, 64L)
        buf.putShort(54, 56)
        buf.putShort(56, 1)
        buf.putInt(64, 1)
        buf.putLong(64 + 48, ptLoadAlign)
        return buf.array()
    }

    private fun buildMinimalDexWithMembers(
        version: String,
        classDescriptors: List<String>,
        fields: List<Pair<Int, String>>,
        methods: List<Pair<Int, String>>
    ): ByteArray {
        val allStrings = mutableListOf<String>()
        allStrings += classDescriptors
        val fieldNameStart = allStrings.size
        allStrings += fields.map { it.second }
        val methodNameStart = allStrings.size
        allStrings += methods.map { it.second }

        val headerSize = 112
        val stringIdsOff = headerSize
        val typeIdsOff = stringIdsOff + allStrings.size * 4
        val fieldIdsOff = typeIdsOff + classDescriptors.size * 4
        val methodIdsOff = fieldIdsOff + fields.size * 8
        val classDefsOff = methodIdsOff + methods.size * 8
        val dataStart = classDefsOff + classDescriptors.size * 32

        val encodedStrings = allStrings.map { s ->
            val utf8 = s.toByteArray(StandardCharsets.UTF_8)
            ByteArray(1 + utf8.size + 1).apply {
                this[0] = s.length.toByte()
                System.arraycopy(utf8, 0, this, 1, utf8.size)
                this[1 + utf8.size] = 0
            }
        }
        val totalSize = dataStart + encodedStrings.sumOf { it.size }
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        buf.position(0)
        buf.put("dex\n$version\u0000".toByteArray(StandardCharsets.US_ASCII))
        buf.putInt(56, allStrings.size)
        buf.putInt(60, stringIdsOff)
        buf.putInt(64, classDescriptors.size)
        buf.putInt(68, typeIdsOff)
        buf.putInt(80, fields.size)
        buf.putInt(84, fieldIdsOff)
        buf.putInt(88, methods.size)
        buf.putInt(92, methodIdsOff)
        buf.putInt(96, classDescriptors.size)
        buf.putInt(100, classDefsOff)

        var strCursor = dataStart
        for (i in allStrings.indices) {
            buf.putInt(stringIdsOff + i * 4, strCursor)
            buf.position(strCursor)
            buf.put(encodedStrings[i])
            strCursor += encodedStrings[i].size
        }
        for (i in classDescriptors.indices) {
            buf.putInt(typeIdsOff + i * 4, i)
            buf.putInt(classDefsOff + i * 32, i)
        }
        for ((i, f) in fields.withIndex()) {
            val off = fieldIdsOff + i * 8
            buf.putShort(off, f.first.toShort())
            buf.putShort(off + 2, 0)
            buf.putInt(off + 4, fieldNameStart + i)
        }
        for ((i, m) in methods.withIndex()) {
            val off = methodIdsOff + i * 8
            buf.putShort(off, m.first.toShort())
            buf.putShort(off + 2, 0)
            buf.putInt(off + 4, methodNameStart + i)
        }
        return buf.array()
    }

    @Test
    fun nativeElfScannerDetectsBuiltInSignatureVerificationHintsWithoutFalsePositives() {
        fun buildSyntheticElf64(payloadText: String): ByteArray {
            val payload = payloadText.toByteArray(StandardCharsets.US_ASCII)
            val total = 256 + payload.size
            val buf = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN)
            buf.put(0, 0x7F.toByte())
            buf.put(1, 'E'.code.toByte())
            buf.put(2, 'L'.code.toByte())
            buf.put(3, 'F'.code.toByte())
            buf.put(4, 2.toByte()) // ELF64
            buf.put(5, 1.toByte()) // Little endian
            buf.putLong(32, 64L)   // e_phoff = 64
            buf.putShort(54, 56)   // e_phentsize = 56
            buf.putShort(56, 1)    // e_phnum = 1
            buf.putInt(64, 1)      // PT_LOAD
            buf.putLong(64 + 48, 16384L) // 16 KB alignment
            buf.position(256)
            buf.put(payload)
            return buf.array()
        }

        val elfWithSigCheck = buildSyntheticElf64(
            "some_engine_symbol\u0000android/content/pm/Signature\u0000META-INF/CERT.RSA\u0000CheckSignatureIntegrity\u0000"
        )
        val resDetected = DexQuickInspector.inspectElfNativeLibrary(ByteArrayInputStream(elfWithSigCheck))
        assertTrue(resDetected.elf64)
        assertEquals(true, resDetected.aligned16Kb)
        assertTrue(resDetected.signatureCheckHints.any { it.contains("android/content/pm/Signature") })
        assertTrue(resDetected.signatureCheckHints.any { it.contains("META-INF/CERT.RSA") })
        assertTrue(resDetected.signatureCheckHints.any { it.contains("CheckSignatureIntegrity") })

        val elfClean = buildSyntheticElf64("glDrawArrays\u0000alSourcePlay\u0000physicsStep\u0000")
        val resClean = DexQuickInspector.inspectElfNativeLibrary(ByteArrayInputStream(elfClean))
        assertTrue(resClean.elf64)
        assertEquals(true, resClean.aligned16Kb)
        assertTrue("Clean native library must have zero signature-check hints", resClean.signatureCheckHints.isEmpty())

        // Verify IntegritySignalScanner, ModdingPotentialAnalyzer, and Exporter surface it honestly as STATIC_HEURISTIC
        val manifest = ManifestSummary(
            packageName = "com.example.nativecheck",
            versionName = "1.0.0",
            versionCode = 10L,
            minSdk = 24,
            targetSdk = 35,
            appComponentFactory = null,
            splitName = null,
            debuggable = false
        )
        val libInfo = NativeLibInfo(
            path = "lib/arm64-v8a/libengine.so",
            abi = "arm64-v8a",
            sizeBytes = elfWithSigCheck.size.toLong(),
            compressed = false,
            elf64 = true,
            elfLoad16KbAligned = true,
            signatureCheckHints = resDetected.signatureCheckHints
        )
        val split = ApkEntrySummary(
            file = File("base.apk"),
            fileName = "base.apk",
            sizeBytes = 100_000L,
            sha256 = "c".repeat(64),
            isBase = true,
            splitName = null,
            dexEntries = listOf("classes.dex"),
            nativeLibs = listOf(libInfo.path),
            abis = setOf("arm64-v8a"),
            hasAsaRuntimeConfig = false,
            nativeLibInfos = listOf(libInfo)
        )
        val mp = ModdingPotentialAnalyzer.analyze(
            manifest = manifest,
            splits = listOf(split),
            detectedEngines = listOf("Android JVM + Native C/C++"),
            allDexPackages = emptyList(),
            allAppClasses = emptyList(),
            moddingSurface = null,
            notableConfigAssets = emptyList(),
            sampleAssets = emptyList()
        )
        assertTrue(
            "Native signature-check hints must be separated under INTEGRITY_DRM",
            mp.excludedSystems.any {
                it.category == ExcludedSystemCategory.INTEGRITY_DRM &&
                    it.evidence.any { ev -> ev.contains("libengine.so") }
            }
        )

        val report = ApkInspectionReport(
            manifest = manifest,
            splits = listOf(split),
            signing = SigningInfoSummary(true, false, true, true, "CN=Dev", "AA:BB", emptyList()),
            allAbis = setOf("arm64-v8a"),
            totalSizeBytes = 100_000L,
            hasAsaRuntimeConfig = false,
            deployedModuleIds = emptyList(),
            moddingPotential = mp
        )
        val signals = IntegritySignalScanner.scan(report)
        val sigSignal = signals.firstOrNull { it.code == "NATIVE_SIGNATURE_CHECK_INDICATION" }
        assertNotNull("Expected NATIVE_SIGNATURE_CHECK_INDICATION signal", sigSignal)
        assertEquals(SignalConfidence.INDICATION, sigSignal!!.confidence)
        assertEquals(EvidenceStage.STATIC_HEURISTIC, sigSignal.stage)

        val md = ApkInspectionReportExporter.format(InspectionExportFormat.MARKDOWN, "NativeCheck", report)
        assertTrue(md.contains("Indikasi Sign-Check"))
        assertTrue(md.contains("META-INF/CERT.RSA"))
        val txt = ApkInspectionReportExporter.format(InspectionExportFormat.TEXT, "NativeCheck", report)
        assertTrue(txt.contains("SIGN_CHECK_HINT="))
    }

    @Test
    fun verifiesPatchManifestPayloadHashesAndExportsEnrichedCertificateMetadata() {
        val tmpZip = File.createTempFile("asa_patch_manifest_test_", ".apk")
        val tmpTampered = File.createTempFile("asa_patch_manifest_tampered_", ".apk")
        try {
            val runtimeBytes = """{"schemaVersion":2,"modules":[]}""".toByteArray(Charsets.UTF_8)
            val diagBytes = """{"schemaVersion":1,"diagnosticsEnabled":true}""".toByteArray(Charsets.UTF_8)
            val rtSha = com.asaforge.guard.security.Sha256Util.hex(runtimeBytes)
            val diagSha = com.asaforge.guard.security.Sha256Util.hex(diagBytes)
            val patchManifestJson = """
                {
                  "schemaVersion": 1,
                  "patchedAtUtc": "2026-12-07T11:00:00Z",
                  "androidConfig": {
                    "packageName": "org.example.game",
                    "versionName": "1.0.0",
                    "versionCode": 100,
                    "splitCount": 1,
                    "previousFactory": "",
                    "patchedFactory": "com.asaforge.bridge.runtime.AsaBridgeComponentFactory"
                  },
                  "patchValidation": {
                    "elf16KbVerified": true,
                    "dexAligned4B": true,
                    "hostCollisionChecked": true
                  },
                  "signatureVerification": {
                    "baseline": {
                      "verified": true,
                      "signerCertSha256": "AA:BB:CC"
                    },
                    "modules": [
                      {
                        "moduleId": "org.example.mod",
                        "version": "1.1.0",
                        "versionCode": 110,
                        "publisherKeySha256": "14:5D:BF:91",
                        "publisherTrustLevel": "TRUSTED_BUILTIN"
                      }
                    ]
                  },
                  "payloadSha256": {
                    "assets/asaforge/runtime-config.json": "$rtSha",
                    "assets/asaforge/diagnostics-config.json": "$diagSha"
                  }
                }
            """.trimIndent().toByteArray(Charsets.UTF_8)

            java.util.zip.ZipOutputStream(tmpZip.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.RUNTIME_CONFIG_ASSET))
                zos.write(runtimeBytes)
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.DIAGNOSTICS_CONFIG_ASSET))
                zos.write(diagBytes)
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.PATCH_MANIFEST_ASSET))
                zos.write(patchManifestJson)
                zos.closeEntry()
            }

            val parsed = ApkInspector.readPatchManifest(tmpZip)
            assertNotNull(parsed)
            assertEquals("org.example.game", parsed!!.targetPackage)
            assertTrue(parsed.hasDiagnosticsConfig)
            assertTrue(parsed.elf16KbVerified)
            assertEquals(1, parsed.moduleSignatures.size)
            assertEquals("TRUSTED_BUILTIN", parsed.moduleSignatures.first().publisherTrustLevel)

            val okHash = ApkInspector.verifyPatchedPayloadHashes(tmpZip)
            assertTrue("Expected all SHA-256 payload hashes to match", okHash.allMatched)
            assertEquals(2, okHash.matchedCount)

            // Write tampered copy where runtime-config.json differs
            java.util.zip.ZipOutputStream(tmpTampered.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.RUNTIME_CONFIG_ASSET))
                zos.write("""{"schemaVersion":2,"modules":["tampered"]}""".toByteArray(Charsets.UTF_8))
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.DIAGNOSTICS_CONFIG_ASSET))
                zos.write(diagBytes)
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry(ApkInspector.PATCH_MANIFEST_ASSET))
                zos.write(patchManifestJson)
                zos.closeEntry()
            }
            val badHash = ApkInspector.verifyPatchedPayloadHashes(tmpTampered)
            assertFalse("Tampered payload must fail SHA-256 verification", badHash.allMatched)
            assertTrue(badHash.mismatchedEntries.contains(ApkInspector.RUNTIME_CONFIG_ASSET))

            // Verify enriched certificate & patch manifest export in Markdown & Text
            val report = ApkInspectionReport(
                manifest = ManifestSummary("org.example.game", "1.0.0", 100L, 28, 35, null, null, false),
                splits = emptyList(),
                signing = SigningInfoSummary(
                    verified = true,
                    v1Scheme = false,
                    v2Scheme = true,
                    v3Scheme = true,
                    signerSubjectDn = "CN=Test Subject",
                    signerCertSha256 = "AA:BB:CC",
                    errors = emptyList(),
                    signerIssuerDn = "CN=Test Issuer",
                    certSerialHex = "1A2B3C",
                    certNotBeforeUtc = "2026-01-01 00:00:00 UTC",
                    certNotAfterUtc = "2050-01-01 00:00:00 UTC",
                    publicKeyAlgorithm = "RSA",
                    signatureAlgorithm = "SHA256withRSA"
                ),
                allAbis = setOf("arm64-v8a"),
                totalSizeBytes = 1024L,
                hasAsaRuntimeConfig = true,
                deployedModuleIds = listOf("org.example.mod"),
                patchManifest = parsed,
                payloadHashVerification = okHash
            )
            val md = ApkInspectionReportExporter.format(InspectionExportFormat.MARKDOWN, "TestGame", report)
            assertTrue(md.contains("CN=Test Issuer"))
            assertTrue(md.contains("1A2B3C"))
            assertTrue(md.contains("SHA256withRSA"))
            assertTrue(md.contains("INTEGRITY_OK"))
            assertTrue(md.contains("TRUSTED_BUILTIN"))

            val txt = ApkInspectionReportExporter.format(InspectionExportFormat.TEXT, "TestGame", report)
            assertTrue(txt.contains("Issuer DN"))
            assertTrue(txt.contains("INTEGRITY_OK"))
        } finally {
            tmpZip.delete()
            tmpTampered.delete()
        }
    }
}
