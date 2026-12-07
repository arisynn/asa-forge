# Asa Forge — Implementation & Verification Progress Log (`ASA_FORGE_PROGRESS.md`)

> **Platform**: **Asa Forge** (`com.asaforge.launcher`, *"Beyond the original."*)  
> **Official Release Signer**: `CN=Asa Forge Official, O=AsaForge, C=ID` (`SHA-256: CA:E7:5D:FA:99:2A:9A:C5:03:41:98:E5:FF:B8:99:37:0C:4C:8A:4B:F5:F3:23:53:29:DA:26:85:3B:46:D4:EE`) — stored locally in gitignored `work/keys/` + GitHub Secrets (`ASAFORGE_KEYSTORE_*`).  
> **Official Ed25519 Module Publisher**: `SHA-256: 14:5D:BF:91:04:E7:DB:7E:BE:30:3A:32:D3:3C:0C:83:34:76:41:FE:5D:AF:77:77:51:CF:34:AD:7D:83:7C:56` (`TRUSTED_BUILTIN`) — private key stored ONLY in gitignored `work/keys/` + GitHub Secret `ASAFORGE_PUBLISHER_ED25519_B64`.

---

## Checkpoint Baseline — WildRE Patcher `v0.1.1`
- **Git Tag**: `v0.1.1-wildre` (`e6a64c8`) — **VERIFIED PASS**.

## Milestone M1 — Rebranding, Hardened Keystore & Clean Baseline Vault
- **Status**: **VERIFIED PASS** (`be13dc7`, CI `#47659951596`, live Android 16 ARM64 `21:23`).

## Milestone M2 — 4-Pillar Architecture, Context-Ready `AsaBridge` Multi-Module & Brand Motion Graphics
- **Status**: **VERIFIED PASS (Exit Gate Closed on Real Android 16 ARM64 Hardware)**
- **Commits**: `16f439b`, `fdd75b7`, `c1b7824` | **CI Run**: `#47662636411` (`PASS`, 12/12 tests)
- **Live Android 16 Device Evidence (`2026-12-06 21:50–21:51`)**:
  - Authentic GPU `AnimatedVectorDrawable` SVG brand splash + vector monogram/wordmark.
  - Patched 2 simultaneous modules from locked Clean Baseline; `PATCHED_AND_VERIFIED (2 ACTIVE)`, `ContextReadyAtInit: true`, `DelegateInvoked: true`.

## Milestone M3 — External `.afmod` Format, Ed25519 Trust Store, Official Release Signing & Zero-Rebuild Proof
- **Status**: **VERIFIED PASS (Exit Gate Closed on Real Android 16 ARM64 Hardware)**
- **Commits**: `ba62bfd`, `5c8981f`, `db07bf5` | **CI Run**: `#47664568190` (`PASS`, 14/14 tests)
- **Live Android 16 Device Evidence (`2026-12-06 22:54–22:55`)**:
  - Installed officially signed `asa-forge-m3-official.apk` (`CN=Asa Forge Official`).
  - Imported all 3 external `.afmod` packages offline via SAF (`TRUSTED_BUILTIN`): `hello_native`, `config_overlay`, and `zero_rebuild`.
  - Confirmed 5-state lifecycle (`PENDING_CHANGES -> ACTIVE`), **`REUSED_LOCKED_CLEAN_BASELINE`** (zero DEX stacking), and all 3 `.afmod` modules running `ACTIVE` simultaneously inside `com.asaforge.sandbox.basic`.

---

## Milestone M4 + M5 — Full 4-Tab Module Manager UI, APK Rollback Vault, Installation History & `bundletool` True Multi-Split Target

- **Status**: **VERIFIED PASS (Exit Gate Closed on Real Android 16 ARM64 Hardware)**
- **Commits**: `691fcf9`, `84ed635`
- **GitHub Actions CI Run**: **`#47671140930`** (`PASS`, 3m15s)
- **Live Android 16 Device Evidence (`2026-12-06 23:15–23:30`)**:
  - **In-Place Official Key Update**: Updated `Asa Forge` (`com.asaforge.launcher`) from M3 to `v0.4.0-m4m5` (`versionCode=4`) in-place with ZERO uninstall; locked Clean Baselines, local keystore (`B2:05:E3:EA...`), and `.afmod` registry preserved intact.
  - **M4 Module Manager, Multi-Version & Diagnostics Export (`23:22` screenshot + exported `asaforge-diagnostics.txt`)**:
    - Imported `mod-zero-rebuild-1.1.0.afmod` (`TRUSTED_BUILTIN`), patched & installed cleanly on `com.asaforge.sandbox.basic`: **`PATCHED_AND_VERIFIED (1 ACTIVE)`**, `versionCode: 110`, `label='ZERO-REBUILD v1.1.0 UPGRADED'`, `ContextReadyAtInit: true`.
    - Confirmed same-signer APK rollback snapshot creation (`Saved same-signer APK rollback snapshot before re-patching`) and offline SAF Diagnostic Log export (`asaforge-diagnostics.txt`).
  - **M5 True Multi-Split Target (`23:30` screenshot on `com.asaforge.sandbox.split`)**:
    - Installed genuine 3-split `bundletool` bundle (`base.apk` + `split_config.arm64_v8a.apk` + `split_config.id.apk`).
    - Imported `mod-split-probe-1.0.0.afmod` (`TRUSTED_BUILTIN`), patched all 3 splits cleanly from locked Clean Baseline, and installed atomically via multi-split `PackageInstaller.Session`.
    - Live output on `Asa Sandbox Split`: **`MULTI_SPLIT_PATCHED_VERIFIED (1 ACTIVE)`**, `InstalledSplitApks: 2 (+1 base = 3 total)`, `HostNativeSplit: Host Split Native OK (libsandbox_split.so in arm64_v8a split, 16KB ELF)`, `LocaleResource: ID-Split Bahasa Indonesia Aktif`, `DelegateInvoked: true`, `AsaBridgeInitialized: true`, `com.asaforge.mod.split_probe v1.0.0 [ACTIVE]` (`ContextReady=true`, `multiSplitHostVerified=true | detectedSplits=2`).
  - **Read-Only Protection Verified (`23:17` screenshot)**: `com.ctugames.km2` (`v1.4.31`, 4 splits, `ORIGINAL_PLAY_STORE`) locked permanently to `READ_ONLY_INSPECT`.
- **Unit & Integration Tests (15/15 PASS)**:
  - `AsaGuardSecurityTest`: **7/7 PASS**
  - `AfmodFormatAndRegistryTest`: **2/2 PASS**
  - `DependencyResolverTest`: **3/3 PASS**
  - `InstallHistoryAndRollbackTest`: **1/1 PASS** (persistent history + APK rollback snapshot save/list/prune + explicit rollback vs data-loss separation)
  - `AsaCorePipelineTest`: **2/2 PASS**
- **Implemented Features**:
  - **M4 Module Manager (4-Tab Navigation Dock)**:
    - **Apps Tab**: Authorized target switcher (`com.asaforge.sandbox.basic` Single APK vs `com.asaforge.sandbox.split` Multi-Split) + permanent fail-closed read-only `com.ctugames.km2` card + exact `moduleId@versionCode` sync detection.
    - **Modules Tab**: Offline SAF `.afmod` import, exact version-aware `ACTIVE` / `PENDING_CHANGES` / `INSTALLED` badges, auto-exclusive multi-version toggle, Module Details modal, SAF `.afmod` Export, and version Delete.
    - **History Tab**: Same-signer **APK Rollback Vault** (auto-snapshots before & after every build, in-place restore preserving app data) + **Clean Baseline Restore** with explicit data-loss warning + persistent **Installation & Patch Timeline**.
    - **Diagnostics Tab**: Device & Android 16 telemetry, Launcher APK SHA-256 (Zero-Rebuild ID), Trusted Publishers Store viewer/unpinner (orthogonal to target policy), live console log, and SAF `.txt` Diagnostic Log Export.
  - **M5 True Multi-Split Target (`bundletool 1.17.2`)**:
    - Built `:targets:sandbox-split:bundleDebug` (`.aab` with ABI/language/density splits + NDK 27.2 16 KB ELF `libsandbox_split.so`).
    - Extracted genuine Android 16 ARM64 split APKs via Google **`bundletool 1.17.2`**:
      1. `base-master_2.apk` (`2,405,534 B`) — base APK
      2. `base-arm64_v8a.apk` (`29,037 B`) — ARM64 native split (`libsandbox_split.so`)
      3. `base-id.apk` (`8,538 B`) — Indonesian language split
    - Built `:sample-modules:mod-split-probe` -> `mod-split-probe-1.0.0.afmod` targeting `com.asaforge.sandbox.split`.
    - Patched all 3 splits via `AsaForgeCli patch-afmod`: `BridgeDex: classes4.dex`, `ModuleDexes: {com.asaforge.mod.split_probe=classes5.dex}`, `ApkVerifierOK: true`.
    - Verified **all 3 patched split APKs** (`base.apk`, `base-arm64_v8a.apk`, `base-id.apk`) with `apksigner verify --min-sdk-version 28 --verbose` (Scheme v2+v3) AND `zipalign -c -v -P 16 4` (16 KB Android 16 alignment).
- **Cryptographic Zero-Rebuild Proof (CI `#47671140930`)**:
  - `asa-launcher-release.apk` (`v0.4.0-m4m5`, `versionCode=4`, signed with `CN=Asa Forge Official`):
    - `SHA-256 = d158800e0983b1debc31d5944d16f1ca66cef04ce43d83411f35e3c594ef450b` (**100% bit-identical** before & after building all 5 `.afmod` files!).
  - Security Audit: **0 `INTERNET`**, **0 `DexClassLoader`/`InMemoryDexClassLoader`/`System.load(`**.
- **Release Artifacts Built (CI `#47671140930`)**:
  - `asa-launcher-release.apk` (`9.2 MB`, `d158800e...`) — **Updates M3 Asa Forge IN-PLACE (zero uninstall!)**
  - `sandbox-split-unpatched.apks` (`2.4 MB`, `09c0c9fa...`) — genuine 3-split bundle
  - `mod-split-probe-1.0.0.afmod` (`3.5 KB`, `e1ad799c...`) — multi-split module
  - `mod-zero-rebuild-1.1.0.afmod` (`3.8 KB`, `38f848ee...`) — v1.1.0 upgrade for multi-version & in-place APK rollback test

---

## Final Release — Asa Forge `v1.0.0` (Standalone Repository `arisynn/asa-forge`)

- **Status**: **RELEASED & CI VERIFIED (PASS)**
- **Standalone Repository**: `https://github.com/arisynn/asa-forge` (public open-source release under MPL-2.0 / Apache-2.0 SDK)
- **GitHub Actions CI Run**: **`#47675299219`** (`PASS`, 15/15 JUnit tests + `bundletool` 3-split E2E + Zero-Rebuild Proof + Security Audit)
- **Official Release APK**: `AsaForge-v1.0.0-official.apk` (`versionCode=100`, `versionName="1.0.0"`)
  - **SHA-256**: `e9472dba043a21ddfa0949e4675acb0cee70409fe5bc7b3a91f762085411a193`
  - **Official Signer**: `CN=Asa Forge Official, O=AsaForge, C=ID` (same permanent keystore — **in-place update over M3/M4 with zero uninstall!**)
- **UI/UX & Release Polish**:
  - Consumer-grade Obsidian Black + Electric Purple Android UI (zero raw terminal dumps on `Aplikasi`, `Modul`, `Riwayat`; technical console tucked cleanly behind collapsible developer toggle in `Info`).
  - 17 custom Lucide-style 24dp vector icons across navigation dock, target cards, action buttons, and timeline rows.
  - Upgraded minimalist stroke-trace -> fill-bloom AF logo intro (`avd_asa_forge_intro.xml` + `AsaSplashOverlay.kt`).
  - Animated AF logo loading modal (`AsaLoadingOverlay.kt`) with human-friendly step feedback.
  - Offline Clean Baseline patching even when target is uninstalled + automatic `onResume()` refresh + rollback snapshot deduplication + guided Clean Baseline restore dialog.
- **Live Android 16 Device Evidence (`2026-12-06 23:58–23:59`)**:
  - Verified `AsaForge-v1.0.0-official.apk` on physical Android 16 ARM64 hardware (`Sandbox Basic` 3 `ACTIVE`, `Sandbox Split` 1 `ACTIVE` across 3 splits, `The Wild Darkness` permanently `READ_ONLY_INSPECT`).

---

## Release — Asa Forge `v1.1.0` (Native Runtime Expansion)

- **Status**: **VERIFIED PASS (Exit Gate Closed on Real Android 16 ARM64 Hardware)**
- **Phases Implemented**: Phases 0–6 (Architecture Hardening, `:asa-bridge-native` Apache-2.0 C ABI + MPL-2.0 Runtime, Single-Owner Lua 5.4.7 Host Adapter, `.afmod` v2 `LUA`+`ASSET` Format, Activity-Scoped Declarative Overlay SDK, `:targets:sandbox-lua` + 2 Independent API v2 `.afmod` Modules, Extended CI with Key Separation)
- **GitHub Actions CI Runs**:
  - **Phase 0 Checkpoint**: **`#47679599556`** (`PASS`, `EPHEMERAL_TEST_KEY`, 2m28s)
  - **Full `v1.1.0` Dev CI**: **`#47716439698`** (`PASS`, `EPHEMERAL_TEST_KEY`, 3m18s, 24/24 JUnit + 10k-cmd native Lua benchmark)
  - **Official Signed Release CI**: **`#47716805858`** (`PASS`, `OFFICIAL_RELEASE`, 3m05s, `CN=Asa Forge Official`, `versionCode=112`)
- **Official Release APK**: `AsaForge-v1.1.0-official.apk` (`versionCode=112`, `versionName="1.1.0"`)
  - **SHA-256 (Zero-Rebuild Verified)**: `7491aa3c855857fad10a5f33c147048b9d3be2a7cca1a4844ed2d4397ac2c88d`
  - **Official Signer**: `CN=Asa Forge Official, O=AsaForge, C=ID` (verified in-place update over `v1.0.0` with zero uninstall)
- **Live Android 16 ARM64 Device Evidence (`2026-12-07 06:24 & 06:46`)**:
  - Updated `Asa Forge` in-place preserving `Sandbox Basic` (`3 modul aktif`), `Sandbox Split` (`1 modul aktif`), Clean Baseline Vault, and local target signer.
  - Imported both API v2 `.afmod` bundles (`mod-lua-forge-kit-1.0.0.afmod` & `mod-lua-vitality-1.0.0.afmod`) offline via SAF (`TRUSTED_BUILTIN`), patched `com.asaforge.sandbox.lua`, and verified live on hardware:
    - **`LUA_SANDBOX_PATCHED_VERIFIED (2 ACTIVE)`**
    - **`DelegateInvoked: true | Source: CONFIG_CLASSPATH_RESOURCE`** (Revision #1 proven on Android 16 ART!)
    - **`BridgeAttached: true | NativeMods: 1`** (`libasa_vitality.so` 16 KB ELF C ABI), **`LuaHooks=2`**
    - **`hostReady=true`** on both `com.asaforge.mod.lua_vitality` and `com.asaforge.mod.lua_forge_kit` (`api=v2`, `overlay=true`)
    - **Activity-scoped floating draggable `AF • 2` Declarative Overlay pill** rendered cleanly with zero `SYSTEM_ALERT_WINDOW` permission
    - Live hardware telemetry: `PSS: 131.4 MB`, `LuaMem: 53.8 KB (peak 53.8 KB)`, `GL Tick p50: 0.55–7.57 ms / p95: 2.15–8.82 ms`
- **Full Regression & Benchmark Details**: See [`docs/REGRESSION_AND_BENCHMARK_REPORT.md`](REGRESSION_AND_BENCHMARK_REPORT.md) and [`docs/ASA_FORGE_NATIVE_RUNTIME_SDK.md`](ASA_FORGE_NATIVE_RUNTIME_SDK.md).
- **GitHub Release**: [`v1.1.0`](https://github.com/arisynn/asa-forge/releases/tag/v1.1.0) (8 clean-room official assets published).

---

## Release — Asa Forge `v1.2.0` (Phase 7 — General-Purpose Dynamic Target Registry & AC-16)

- **Status**: **VERIFIED PASS (Exit Gate Closed on Real Android 16 ARM64 Hardware)**
- **Phases Implemented**: Phase 7 (`ModificationScope` & hard-prohibited `ProhibitedScope`, 5-state `TargetStatus` taxonomy `SUPPORTED` / `UNSUPPORTED` / `INCOMPATIBLE` / `AUTHORIZATION_REQUIRED` / `TECHNICALLY_BLOCKED`, `SignalConfidence.INDICATION` vs `VERIFIED_BARRIER` anti-false-positive separation, dynamic `TargetRegistryStore` + `TargetEligibilityEvaluator`, `AxmlManifestEditor` attribute insertion for ordinary Android manifests without `android:appComponentFactory`, `.afmod` `modificationScopes` metadata, Dynamic Target Registry & Inspector UI, narrow `MAIN`/`LAUNCHER` `<queries>`, and **AC-16** external authorized app `org.karisyono.offlinenotes` + `mod-notes-accessibility`).
- **GitHub Actions CI Runs**:
  - **Dev CI (`EPHEMERAL_TEST_KEY`)**: **`#47719670543`** (`PASS`, 3m24s, **28/28 JUnit tests PASS** + C++17 Lua benchmark + AC-16 E2E)
  - **Official Signed Release CI (`OFFICIAL_RELEASE`)**: **`#47720070110`** (`PASS`, 3m31s, `CN=Asa Forge Official`, `versionCode=120`)
- **Official Release APK**: `AsaForge-v1.2.0-official.apk` (`versionCode=120`, `versionName="1.2.0"`)
  - **SHA-256 (Zero-Rebuild Verified)**: `9cc12677452104c18d084b9aa364432747dc5f3587056e002fe476db1fd060cb`
  - **Security Audit**: `0 INTERNET`, `0 QUERY_ALL_PACKAGES`, `0` launcher code execution, zero hardcoding of `org.karisyono.offlinenotes` in platform code.
- **Live Android 16 ARM64 Device Evidence (`2026-12-07 06:46 & 07:59`)**:
  - Verified open **`ASA FORGE OVERLAY`** multi-module tabbed drawer (`Vitality` | `Forge Kit` + searchable `Item Spawner`) on `com.asaforge.sandbox.lua`.
  - Verified **AC-16 External Authorized App** live on Android 16 ARM64: registered `org.karisyono.offlinenotes` (`Offline Notes`) via `offline-notes.target.json`, patched with `mod-notes-accessibility-1.0.0.afmod` (inserting `android:appComponentFactory` into an ordinary app manifest with zero launcher rebuild), and verified **`Offline Notes • Accessible Mode`** high-contrast typography + **`AF • 1`** floating overlay pill + interactive note entry!
- **GitHub Release**: [`v1.2.0`](https://github.com/arisynn/asa-forge/releases/tag/v1.2.0).

---

## Release Candidate — Asa Forge `v2.0.0-rc1` (Batches B1–B8 Full Platform Maturation)

- **Status**: **AUTOMATED CI & EMULATOR VERIFIED — PENDING FINAL PHYSICAL ANDROID 16 ARM64 HARDWARE ACCEPTANCE TEST**
- **Batches Implemented**:
  - **Batch B1**: Offline `.apk`/`.apks`/`.xapk` bundle ingestion (`BundleArchiveExtractor` with ZipSlip/ZipBomb/duplicate guards + `CleanBaselineVault.importOfflineBundle`).
  - **Batch B2**: `AsaBridge SDK v3` (`AsaApiVersion.V3 = 3`, additive `AsaModulePreferences` + atomic `FileBackedModulePreferences`, per-target `ModuleProfileStore`).
  - **Batch B3**: Crash-Loop `SafeModeGuard` (2-strike automatic quarantine) & `RuntimeDiagnosticsStore` wired into `AsaRuntimeCoordinator`.
  - **Batch B4**: Declarative Overlay SDK v2 (`AsaDeclarativeOverlayHost` preference auto-persistence + Reset Defaults, persistent magnetic edge-snap pill, panel opacity, automatic Landscape Dual-Pane layout, built-in `AF Info` diagnostics/safe-mode/history tab).
  - **Batch B5**: Native Bridge v2 (`asa_native_abi.h` additive capabilities, Apache-2.0 header-only `asa_plugin_host_helper.hpp` non-Lua C++17 host adapter, 4-thread 50,000-command ASan+UBSan stress suite).
  - **Batch B6**: Ed25519-signed `.aftarget` packs (`SignedTargetPack`) + `asa-cli v2` (`sign-target-pack`, `verify-target-pack`, `validate-target-descriptor`, `scaffold-module`, direct `.apks`/`.xapk`/`.aftarget` patching).
  - **Batch B7**: Launcher `v2.0.0` UX (`versionCode=200`, offline `.apk`/`.apks`/`.xapk` baseline import, signed `.aftarget` import with trust confirmation, per-target module preset profiles, Modules tab search & filter chips, Robolectric UI tests).
  - **Batch B8**: Extended CI with Android 14 (API 34 `x86_64`) KVM Emulator UI verification, full report & consolidated release candidate bundle.
- **Official Release CI Run (`OFFICIAL_RELEASE`)**: **`#47733186419`** (`PASS`: `build-and-verify` `4m35s` + `emulator-ui-verify` `1m51s`)
  - **JUnit & Robolectric Suite**: **41 / 41 PASS** across all 5 modules (`0` failures, `0` skipped)
  - **Native C++17 ASan+UBSan 50k Stress**: **PASS** (`80,236 cmds/sec`, `623.16 ms`, `0` leaks, `0` UB)
  - **Android 14 API 34 KVM Emulator UI Verification**: **PASS** (`EMULATOR_UI_VERIFY_OK`, Launcher v2.0.0 + AC-16 `org.karisyono.offlinenotes` `Accessible Mode` + `AF` pill, `0` crashes)
- **Official Release Candidate APK**: `AsaForge-v2.0.0-rc1-official.apk` (`versionCode=200`, `versionName="2.0.0"`, `CN=Asa Forge Official`)
  - **SHA-256 (Zero-Rebuild Verified)**: `5ba0c82b9cc2f13a70a2d1521d53127ff67e71715824c3aa2b6c938dd6c0aca2`
- **Reports**: See [`docs/V2_TEST_AND_BENCHMARK_REPORT.md`](V2_TEST_AND_BENCHMARK_REPORT.md) and [`docs/KNOWN_ISSUES.md`](KNOWN_ISSUES.md).
