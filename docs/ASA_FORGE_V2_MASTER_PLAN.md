# Asa Forge `v2.0.0` — Master Batch Development Plan (`docs/ASA_FORGE_V2_MASTER_PLAN.md`)

> **Platform**: **Asa Forge** (*"Beyond the original."*) — General-Purpose Modular Android Patching Platform  
> **Repository**: `https://github.com/arisynn/asa-forge` (MPL-2.0 Core / Apache-2.0 SDK & Native C ABI / MIT Lua 5.4.7)  
> **Author / Maintainer**: Karisyono (`arisyn@outlook.co.id`)  
> **Verified Baseline**:
> - `v1.0.0` (`5096043`) — Released & verified on Android 16 ARM64 (`Sandbox Basic` + `Sandbox Split`).
> - `v1.1.0` (`fc7cca0`) — Released & verified on Android 16 ARM64 (`Sandbox Lua`, `CONFIG_CLASSPATH_RESOURCE`, single-owner Lua 5.4.7, C ABI `libasa_vitality.so`, Declarative Overlay `AF • 2`).
> - `v1.2.0` (`daa6773`, `versionCode=120`) — Verified on Android 16 ARM64 (`07:59` screenshot: **AC-16** `Offline Notes • Accessible Mode` + `AF • 1` on external app `org.karisyono.offlinenotes` via Dynamic Target Registry with zero hardcoded package & zero launcher rebuild).
> **Execution Strategy**: **Continuous Batch Development toward `v2.0.0-rc1`** — automated JVM unit tests, integration tests, C++17 ASan/UBSan + benchmark harness, Robolectric/Android Emulator UI tests, and GitHub Actions CI across all batches, culminating in **ONE consolidated final physical Android 16 ARM64 hardware acceptance test**.

---

## 1. Executive Summary & Architectural Invariants

Asa Forge has completed its foundational platform milestones (`v1.0.0` -> `v1.1.0` -> `v1.2.0`) and proved every core capability on physical Android 16 ARM64 non-root hardware. Moving to **`v2.0.0`**, development shifts from small single-milestone device loops to **batch engineering** focused on turning Asa Forge into a complete, resilient, developer-ready general-purpose modular Android platform.

### Non-Negotiable Platform Invariants (Preserved 100% in `v2.0.0`)
1. **Clean-Room & Open-Source Dual Licensing**: Core/Launcher/Runtime under **MPL-2.0**, Java & C ABI SDKs under **Apache-2.0**, unmodified Lua 5.4.7 under **MIT**, brand/trademarks separate (`TRADEMARKS.md`).
2. **100% Offline-First, Non-Root**: `0` `INTERNET` permission, `0` `QUERY_ALL_PACKAGES` permission, `0` telemetry/backend dependencies, `0` root/`su`/`ptrace`/BlackBox ART mutation.
3. **Zero Module Code Execution in Launcher**: `AsaLauncher` remains strictly a cryptographically validating packager/installer (`0` `DexClassLoader`, `0` `InMemoryDexClassLoader`, `0` `System.load(` of module code).
4. **Full Backward Compatibility**: Frozen `v1.0.0`, `v1.1.0`, and `v1.2.0` `.afmod` archives MUST verify, negotiate API `1..3`, and run cleanly without recompilation.
5. **Independent Security, Integrity & Authorization**:
   - Ed25519 signature + SHA-256 payload verification + live publisher trust re-verification.
   - 5-state Target Registry (`SUPPORTED`, `UNSUPPORTED`, `INCOMPATIBLE`, `AUTHORIZATION_REQUIRED`, `TECHNICALLY_BLOCKED`) with strict separation of `SignalConfidence.INDICATION` vs `SignalConfidence.VERIFIED_BARRIER` (zero false-positive `NO-GO`).
   - Hard unconditional prohibition of out-of-scope categories (`MONETIZATION_BILLING`, `PAID_CONTENT_BYPASS`, `AUTH_SERVER_MANIPULATION`, `MULTIPLAYER_CHEAT`, `DRM_INTEGRITY_BYPASS`) — and `modificationScopes` is **never** treated as a code-level security proof.
   - Clean Baseline Vault & Same-Signer APK Rollback Vault preserved for every target.

---

## 2. Objective Gap Evaluation: Asa Forge (`v1.2.0`) vs. Jester Mods (`v4.7.1`)

Based on the prior technical audit (`JESTER_ARCHITECTURE.md`, `BLACKBOX_ANALYSIS.md`, `COMPATIBILITY_MATRIX.md`, `JESTER_PATCH_DIFF.md`, `ASA_FORGE_TARGET_FEASIBILITY.md`) and Asa Forge `v1.2.0` actual implementation:

| Capability Dimension | Asa Forge `v1.2.0` (Current) | Jester Mods `v4.7.1` (Audited) | Gap Classification | `v2.0.0` Action |
|---|---|---|---|---|
| **Android 16 (API 36) Non-Root Bootstrap** | `AsaBridgeComponentFactory` + `AxmlManifestEditor` (both **replace & insert** `android:appComponentFactory`!) + `CONFIG_CLASSPATH_RESOURCE` proven on API 36. | Direct-Patch `ModComponentFactory` works on API 36; BlackBox (`JniHook.cpp`) broken/disabled on API >= 36. | **Asa Forge Leads** | Remove legacy fallback dead code (optional strict mode) after keeping safe `DEFAULT_SUPER` path. |
| **Offline-First & Zero Server Dependency** | 100% offline, `0` `INTERNET`, open signed `.afmod` + `.target.json`. | Depends on Cloudflare Workers backend, online attestation, remote update activity. | **Asa Forge Leads** | Maintain `0` `INTERNET`; add offline signed **Target Registry Packs (`.aftarget`)**. |
| **Clean Baseline & Rollback Vault** | Locked Clean Baseline Vault + Same-Signer Rollback Vault + History timeline. | Re-patches installed APK without multi-snapshot rollback vault. | **Asa Forge Leads** | Add **Per-Target Module Preset Profiles** + **Crash-Loop Safe-Mode Auto-Recovery**. |
| **Split APK / `.apks` / `.xapk` Direct Ingestion** | Inspects & patches installed multi-split targets + CLI directory; launcher UI cannot yet import offline `.apks`/`.xapk` bundles directly into Clean Baseline Vault. | Supports importing split bundles & direct patching workflows. | **Legitimate Gap (P0)** | **Batch B1**: Native offline `.apk` / `.apks` / `.xapk` Clean Baseline importer + atomic multi-split installer in launcher & CLI. |
| **Persistent In-App Module Settings & Presets** | `AsaDeclarativeOverlayHost` renders rich UI controls, but slider/toggle/input state resets to defaults when target app restarts. | `Preferences.java` persists all feature toggles/sliders across restarts. | **Legitimate Gap (P0)** | **Batch B2**: `AsaModulePreferences` (namespaced per-module persistent store inside target app's private `filesDir`) + auto-hydrate Declarative Overlay state + Reset/Export Preset actions. |
| **Crash Isolation, Safe Mode & Runtime Diagnostics** | Managed JVM exceptions caught per module; native crash boundaries documented honestly; basic logcat + HUD string. | Emits `diagnostics.json` in patched process. | **Legitimate Gap (P0)** | **Batch B3**: **Crash-Loop Safe-Mode Guard** (auto-disables a failing managed module after 2 consecutive startup crashes, keeps host app bootable), structured `asaforge-runtime-diagnostics.json`, & diagnostic viewer in overlay. |
| **Overlay UX Maturity** | Sleek tabbed drawer + draggable `AF • N` pill + search/toggle/slider/input/collapsible. | Draggable menu, saved position, opacity/size customization, responsive layout. | **Legitimate Gap (P1)** | **Batch B4**: Save pill position & panel opacity/scale in `AsaModulePreferences`, magnetic edge snap, live command history log tab, smooth landscape dual-pane layout, & `AsaApiVersion.V3` additive hooks (`onActivityResumed`, `onConfigurationChanged`, `getPreferences()`). |
| **Multi-Engine Host Adapter & Resource Overlay** | JVM `AppComponentFactory` + C++17 `asa_native_abi.h` + Single-Owner Lua 5.4.7 `FrameCommandQueue`. | `GameThreadBridge` (Unity/Cocos2dx GL thread), JNI feature bridge, native hooks (`Dobby`/`KittyMemory`). | **Partial Legitimate Gap (P1)** | **Batch B5**: Add clean-room **Engine Host Adapter Contracts** (`AsaHostAdapter` for generic `GLSurfaceView`/NDK C++, Lua 5.4, & authorized Unity/Godot plugin hosts via explicit callbacks — zero unauthorized memory scanning/inline hooking) + safe **Module Asset Override Hook** API. |
| **Ecosystem Developer Tooling & Signed Target Packs** | CLI `inspect-target`, `build-afmod-v2`, `verify-afmod`, `patch-afmod`; unsigned local `.target.json`. | Remote module catalog & repo distribution. | **Legitimate Gap (P1)** | **Batch B6**: Ed25519-signed **`.aftarget` Target Registry Packs**, `asa-cli scaffold-module` / `validate-target` / `sign-target-pack` / `verify-target-pack`, and offline **Bundle Export/Share** (export target profile + modules as a reproducible offline pack). |
| **Launcher UX Polish (Consumer v2.0)** | Clean 4-tab Obsidian + Electric Purple UI; module tab lacks search/filter/target grouping & batch profiles. | Categorized launcher UI with search & profiles. | **Legitimate Gap (P2)** | **Batch B7**: Launcher `v2.0.0` UX overhaul — module search & target filter chips, per-target Saved Profiles (e.g., "Default", "Accessibility", "Performance"), 5-state Target Registry visual matrix, Safe-Mode status badge, & guided offline `.apks`/`.xapk` import wizard. |
| **Closed-Source Anti-Tamper Bypass / Root `ptrace` / GmsCore Auth Rewrite / Online Server** | **Absent by Design** | `libYourSaviour.so`, root `ptrace`, BlackBox, optional `GmsCoreDexPatcher`, Cloudflare server. | **Deliberate Non-Parity (Red Line)** | **PERMANENTLY EXCLUDED** — Asa Forge will NEVER bypass DRM, Play Integrity, APK signature checks, billing/IAP, paid entitlements, auth/servers, or multiplayer fairness. |

---

## 3. Master Architecture & Batch Dependency Graph (`v2.0.0`)

```mermaid
flowchart TD
    GATE12["Step 0: Close & Tag v1.2.0 Release<br/>(Hardware AC-16 Verified 07:59)"] --> B1
    GATE12 --> B2
    GATE12 --> B6

    subgraph CoreBatches["Parallelizable Core Platform Batches (P0)"]
        B1["Batch B1 (P0): Offline .apk/.apks/.xapk<br/>Clean Baseline Ingestion & Multi-Split Engine"]
        B2["Batch B2 (P0): AsaBridge SDK v3,<br/>AsaModulePreferences & Persistent Overlay State"]
        B3["Batch B3 (P0): Crash-Loop Safe-Mode Guard<br/>& Structured Runtime Diagnostics"]
    end

    subgraph RuntimeEcosystem["Runtime & Ecosystem Batches (P1)"]
        B4["Batch B4 (P1): Declarative Overlay SDK v2<br/>(Saved Pos/Opacity, Edge Snap, Landscape Split-Pane, Cmd History)"]
        B5["Batch B5 (P1): Multi-Engine Native Host Adapters<br/>(C++17 ASan/UBSan, Generic GL/Lua/Plugin Contracts)"]
        B6["Batch B6 (P1): Signed .aftarget Packs<br/>& Developer CLI v2 (scaffold/sign/verify)"]
    end

    subgraph UXAndValidation["Launcher v2.0 & Automated Verification (P2 + Gate)"]
        B7["Batch B7 (P2): Asa Launcher v2.0.0 UX<br/>(Search/Filter, Saved Profiles, Target Matrix, .apks Wizard)"]
        B8["Batch B8 (P0): Full Automated Verification Suite<br/>(Unit + Integration + C++ ASan/UBSan + Android Emulator UI Tests)"]
        RC["v2.0.0-rc1 Official Release Candidate Bundle<br/>(ONE Consolidated Physical Android 16 Hardware Test)"]
    end

    B2 --> B3
    B2 --> B4
    B3 --> B4
    B2 --> B5
    B1 --> B7
    B3 --> B7
    B6 --> B7
    B4 --> B8
    B5 --> B8
    B7 --> B8
    B8 --> RC
```

---

## 4. Detailed Batch Specifications, Priorities & Dependencies

### Step 0 — Close `v1.2.0` Hardware Gate (Immediate Pre-Batch)
- Record verified Android 16 ARM64 hardware proof from `07:59` (`Offline Notes • Accessible Mode` + `AF • 1` on `org.karisyono.offlinenotes`) and `06:46` (`ASA FORGE OVERLAY` open drawer on `Sandbox Lua`) in `docs/ASA_FORGE_PROGRESS.md`.
- Tag and publish GitHub Release **`v1.2.0`** cleanly before branching into `v2.0.0` batch engineering.

---

### Batch B1 (`P0` — Foundation) — Offline `.apk` / `.apks` / `.xapk` Clean Baseline Ingestion
- **Goal**: Allow users and CLI to import unpatched `.apk`, Google `bundletool` `.apks`, or standard `.xapk` archives directly into `CleanBaselineVault` via SAF **even before the target app is installed**, inspect them read-only, validate 5-state `TargetStatus`, patch, and install atomically!
- **Components**:
  - `asa-core/.../split/BundleArchiveExtractor.kt` (**NEW**): Hardened `SafeZipGuard`-backed extractor for `.apks` & `.xapk` (rejects ZipSlip, ZipBomb, nested traversal, and non-matching package splits; validates `base.apk` + ABI/density/lang splits).
  - `asa-core/.../split/CleanBaselineVault.kt` (**MODIFY**): Add `importOfflineBundle(bundleFile, vaultRoot)` verifying unpatched status (`!hasAsaRuntimeConfig`), uniform packageName across all splits, and SHA-256 baseline lock.
  - `asa-core/.../cli/AsaForgeCli.kt` (**MODIFY**): Accept `.apks` / `.xapk` directly in `inspect-target` and `patch-afmod`.
- **Automated Tests**: Unit + integration tests covering valid `.apks`, valid `.xapk`, ZipSlip-poisoned `.apks` rejection, mismatched-package split rejection, and already-patched baseline rejection.

---

### Batch B2 (`P0` — Core Runtime) — `AsaBridge SDK v3` & `AsaModulePreferences`
- **Goal**: Give every `.afmod` module clean, namespaced persistent storage inside the target app's private directory (`filesDir/asaforge/prefs/<moduleId>.json`) and auto-persist all Declarative Overlay toggle/slider/input values across app restarts — **100% backward-compatible with API v1 (`v1.0.0`) & API v2 (`v1.1.0`/`v1.2.0`) modules**.
- **Components**:
  - `asa-bridge-sdk` (**Apache-2.0**):
    - `AsaApiVersion.V3 = 3`, `CURRENT = 3`.
    - `AsaModulePreferences.java` (**NEW**): `getBoolean`, `putBoolean`, `getDouble`, `putDouble`, `getString`, `putString`, `remove`, `clear`, `exportJson`, `importJson` (atomic temp-file + rename writes, size-capped `<= 256 KB` per module).
    - Additive `default` methods on `AsaBridgeContext`: `getPreferences()`, `getRuntimeDiagnosticsJson()`, `isSafeModeActive()`.
    - Additive `default` callbacks on `AsaModuleEntry`: `onActivityResumed(Activity, AsaBridgeContext)`, `onConfigurationChanged(Activity, AsaBridgeContext)`.
  - `asa-module`: Bump `AfmodApiNegotiator.MAX_SUPPORTED_ASA_API = 3` (still negotiating `v1.0.0` `1..1` -> `1`, `v1.1.0`/`v1.2.0` `2..2` -> `2`, `v2.0.0` `3..3` -> `3`!).
  - `asa-bridge-runtime`: Implement `FileBackedModulePreferences.java` + wire `AsaRuntimeCoordinator` to supply per-module `AsaModulePreferences` and forward `onActivityResumed`/`onConfigurationChanged`.
- **Automated Tests**: JVM tests for `FileBackedModulePreferences` atomic persistence, corrupt-JSON recovery, 256 KB quota enforcement, API `1..3` negotiation, and real frozen `v1.0.0` + `v1.1.0` + `v1.2.0` `.afmod` compatibility!

---

### Batch B3 (`P0` — Reliability) — Crash-Loop Safe-Mode Guard & Structured Runtime Diagnostics
- **Goal**: Guarantee that a misbehaving managed `.afmod` module NEVER permanently bricks a patched target app.
- **Components**:
  - `asa-bridge-runtime/.../SafeModeGuard.java` (**NEW**):
    - Writes a lightweight per-module startup marker (`filesDir/asaforge/safemode/<moduleId>.boot`) before calling `onModuleInit()` / `onActivityCreated()`, clearing it once the Activity reaches steady state (`postDelayed(3000ms)` after `onActivityResumed`).
    - Tracks consecutive unhandled startup crashes; if `crashCount >= 2`, marks `<moduleId>` as `QUARANTINED_SAFE_MODE`, skips loading it on subsequent boots, and surfaces a clear Safe-Mode indicator + one-tap **"Reset Safe Mode"** action inside the overlay / diagnostics!
    - Explicitly preserves honest native crash documentation: Safe-Mode recovers on the *next* launch even after a native `SIGSEGV`/`SIGABRT` during `onModuleInit` (because the boot marker persists on disk before the native crash kills the process!), while still never claiming `try/catch` can catch `SIGSEGV` in-process!
  - `asa-bridge-runtime/.../RuntimeDiagnosticsStore.java` (**NEW**):
    - Writes structured `filesDir/asaforge/runtime-diagnostics.json` (delegate source, API versions, per-module state, init latency ms, Safe-Mode quarantines, native queue stats).
- **Automated Tests**: Unit tests simulating 1st crash (still retries), 2nd consecutive crash (auto-quarantines to Safe Mode), clean steady-state boot (resets crash counter), and manual Safe-Mode reset.

---

### Batch B4 (`P1` — Overlay UX) — Declarative Overlay SDK v2
- **Goal**: Elevate `AsaDeclarativeOverlayHost` to full daily-driver ergonomics while keeping **zero `SYSTEM_ALERT_WINDOW` permission**.
- **Components**:
  - `asa-bridge-runtime/.../overlay/AsaDeclarativeOverlayHost.java` (**MODIFY**):
    - **Auto-Persistence**: Hydrates every `toggle`, `slider`, `number_input`, and `text_input` from `ctx.getPreferences()` on mount, persists every change, and provides a **"Reset Defaults"** button per module.
    - **Saved Pill Position & Magnetic Edge Snap**: Remembers last dragged `AF • N` coordinates in overlay host prefs and smoothly snaps to nearest left/right viewport edge (clamped to `WindowInsets` safe area on portrait & landscape).
    - **Landscape Dual-Pane Layout**: Automatically switches to a side-by-side tab rail + control scroll area in landscape orientation so controls stay ergonomic on wide game screens.
    - **Overlay Settings & Diagnostics Tab**: Built-in `AF` system tab displaying live module telemetry (`ACTIVE` / `FAILED` / `SAFE_MODE`), panel opacity slider (`70%..100%`), last 20 command responses (`statusCode`, latency), and Safe-Mode recovery button.
- **Automated Tests**: Robolectric / Android instrumentation tests verifying schema parsing, persistence hydration, edge-clamp math across portrait/landscape, Safe-Mode tab rendering, and zero-leak `detachFromActivity` on `Activity.destroy()`.

---

### Batch B5 (`P1` — Native & Multi-Engine) — Native Bridge v2, C++17 ASan/UBSan & Multi-Engine Host Contracts
- **Goal**: Harden `:asa-bridge-native` for production stability across multiple authorized native engine types without breaking `ASA_NATIVE_ABI_VERSION = 1`.
- **Components**:
  - `asa-bridge-native/include/asaforge/asa_native_abi.h` (**Apache-2.0**, additive v1.1 struct-size guarded):
    - Keep `ASA_NATIVE_ABI_VERSION = 1` binary-compatible; add explicit `ASA_HOST_ENGINE_GENERIC_GL`, `ASA_HOST_ENGINE_LUA54`, `ASA_HOST_ENGINE_PLUGIN_BRIDGE` flags and `read_pref_string` / `write_pref_string` host callbacks.
  - `asa-bridge-native/include/asaforge/asa_plugin_host_helper.hpp` (**NEW**, Apache-2.0):
    - Clean-room header-only C++17 host adapter for non-Lua native C++ apps/engines (e.g., authorized Godot/SDL/OpenGL/Unity native plugin hosts) exposing bounded `FrameCommandQueue` command dispatch without requiring Lua 5.4.
  - `asa-bridge-native/tests/test_bridge_and_lua.cpp` (**MODIFY**):
    - Add multi-threaded producer-consumer stress test (4 UI threads enqueueing concurrently while 1 GL thread drains), memory-cap exhaustion stress, instruction-hook runaway recovery, and **run under GCC/Clang AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`) in CI!**
- **Automated Tests**: Host C++17 ASan/UBSan zero-leak/zero-UB pass + 50,000-command concurrent stress benchmark in CI.

---

### Batch B6 (`P1` — Ecosystem Tooling) — Signed `.aftarget` Target Registry Packs & `asa-cli` v2
- **Goal**: Enable community & maintainers to share verified, tamper-evident Target Registry descriptors offline without hardcoding targets in `AsaLauncher`.
- **Components**:
  - `asa-guard/.../policy/SignedTargetPack.kt` (**NEW**):
    - `.aftarget` container (ZIP with `target.json` + `META-INF/ASA_TARGET.sig` + `META-INF/PUBLISHER.pub` signed by Ed25519 over exact raw UTF-8 `target.json` bytes, verified via `SafeZipGuard` + `StrictJsonParser` + `PublisherTrustStore`).
    - Still supports unsigned local `.target.json` (marked `LOCAL_USER_DECLARED`), while signed `.aftarget` shows verified publisher trust badge (`TRUSTED_BUILTIN` / `TRUSTED_USER_PINNED`) — and **still enforces** independent target identity, `VERIFIED_BARRIER` scanner, and prohibited scope hard-blocks!
  - `asa-core/.../cli/AsaForgeCli.kt` (**MODIFY**):
    - Add `sign-target-pack`, `verify-target-pack`, `validate-target-descriptor`, and `scaffold-module` (generates a ready-to-build Apache-2.0 `.afmod` starter skeleton with `build.gradle.kts`, `AsaModuleEntry`, `overlay_schema.json`, and README).
- **Automated Tests**: Ed25519 sign/verify/tamper-rejection tests for `.aftarget`, prohibited-scope rejection inside signed `.aftarget`, and CLI scaffold/validate E2E in CI.

---

### Batch B7 (`P2` — Launcher v2.0.0 UX) — Consumer-Grade `Asa Forge v2.0.0` Launcher
- **Goal**: Deliver a polished, fast, intuitive `v2.0.0` (`versionCode=200`, `versionName="2.0.0"`) Android 16 launcher built on all Batch B1–B6 capabilities.
- **Components**:
  - **Target Profiles & Presets (`asa-module/.../registry/ModuleProfileStore.kt` NEW)**: Save & switch named per-target module sets (e.g., *"Minimal"*, *"Full Lua Kit"*, *"Accessibility"*) with one tap.
  - **Offline `.apks` / `.xapk` Guided Baseline Import**: Directly in `Aplikasi` tab — if a target isn't installed yet, offer **"Impor Baseline (.apk/.apks/.xapk)"** via SAF to stage, inspect, patch, and install cleanly!
  - **Modules Tab Search & Target Filter Chips**: Instant search bar + filter chips (`Semua`, `Aktif`, per-target) + clear API version (`API v1`/`v2`/`v3`) and `modificationScopes` badges.
  - **Target Registry Manager**: Supports importing both `.target.json` and signed `.aftarget` packs, clear 5-state visual status cards, separated `INDICATION` vs `VERIFIED_BARRIER` breakdown, and per-target rollback vault.
- **Automated Tests**: `ModuleProfileStore` unit tests + Robolectric/Espresso launcher UI smoke tests verifying all 4 tabs, target switcher, search filter, and 5-state evaluation rendering without crashes.

---

### Batch B8 (`P0` — Automated Verification & CI Pipeline) — Full Automated Quality Gate
- **GitHub Actions CI (`.github/workflows/build-asa-forge.yml`)** expanded to 5 automated jobs/stages:
  1. **JVM Unit & Integration Suite (`>= 45` tests)**: `:asa-guard:test`, `:asa-module:test`, `:asa-core:test`, `:asa-bridge-runtime:testDebugUnitTest`, `:asa-launcher:testDebugUnitTest` (Robolectric UI & ViewModel/Store tests!).
  2. **Native C++17 Sanitizer & Stress Benchmark**: `g++ -std=c++17 -O2 -fsanitize=address,undefined` running multi-threaded `FrameCommandQueue` + single-owner Lua 5.4.7 + 50,000-command benchmark.
  3. **Android Emulator Automated Instrumentation Test Job** (using `reactivecircus/android-emulator-runner@v2` with KVM on `ubuntu-latest`, API 35/36):
     - Automatically installs `asa-launcher`, `sandbox-lua`, and external AC-16 `offline-notes`, runs instrumented `androidTest` verifying `AsaDeclarativeOverlayHost` rendering, preference persistence across Activity recreation, and Safe-Mode auto-quarantine!
     - *Resilience Fallback*: Configured with a bounded timeout and explicit reporting so if a runner environment lacks nested KVM on a given day, Robolectric + host JVM/C++ suites still complete cleanly and any emulator limitation is honestly logged in `KNOWN_ISSUES.md` (never silently claimed as passed!).
  4. **Stage 1 -> Stage 2 Zero-Rebuild & Multi-Version Compatibility Proof**:
     - Builds `AsaForge-v2.0.0-official.apk` (`versionCode=200`) BEFORE external `.afmod` & `.aftarget` packs.
     - Verifies **frozen `v1.0.0`, `v1.1.0`, and `v1.2.0` `.afmod` archives** downloaded directly from GitHub Releases!
     - Runs E2E patching across: `sandbox-basic` (API v1), `sandbox-split` (`.apks` direct import!), `sandbox-lua` (API v2/v3 + C ABI + Lua 5.4), and external `org.karisyono.offlinenotes` (AC-16 signed `.aftarget` + `mod-notes-accessibility`, zero hardcoded package!).
     - Asserts bit-identical `AsaForge-v2.0.0-official.apk` SHA-256 (`ZERO_REBUILD_CHECK`), `apksigner verify --min-sdk-version 28`, `zipalign -c -v -P 16 4`, `0 INTERNET`, `0 QUERY_ALL_PACKAGES`, and `0` launcher code execution.
  5. **Automated Release Candidate Packaging**: Produces one self-contained `v2.0.0-rc1` bundle (`AsaForge-v2.0.0-rc1-official.apk`, all reference targets + AC-16 external app, all `.afmod` & `.aftarget` packs, `V2_TEST_AND_BENCHMARK_REPORT.md`, and `KNOWN_ISSUES.md`).

---

## 5. Risk Register & Resilience Plan

| ID | Risk | Impact | Likelihood | Concrete Mitigation |
|---|---|---|---|---|
| **R1** | GitHub Actions runner KVM / Android Emulator flakiness or API 36 system-image download timeouts | Medium | Medium | Run Android Emulator instrumentation test as an isolated CI job (`api-level: 35` stable Google APIs image + KVM check) backed by fast deterministic **Robolectric JVM UI tests** inside `:asa-bridge-runtime` and `:asa-launcher`. Never falsely claim emulator pass if skipped; document honestly in `KNOWN_ISSUES.md`. |
| **R2** | `AxmlManifestEditor` edge cases on diverse external APKs (e.g., UTF-16 string pools, missing `resMap`, existing `idIndex`/`classIndex`/`styleIndex` attributes) | High | Low | Add comprehensive unit tests covering UTF-8 & UTF-16 string pools, replacement + insertion + `idIndex`/`classIndex` index-shift verification, and `aapt2 dump xmltree` validation in CI on every patched APK. |
| **R3** | `.xapk` format variations (APKPure `manifest.json` vs `bundletool` `.apks` `splits/*.apk`) | Medium | Medium | Support both `bundletool` `.apks` (`splits/*.apk` or root `*.apk`) and `.xapk` (root/nested `*.apk` ignoring OBB or rejecting unsupported OBB explicitly with `INCOMPATIBLE` message) inside `BundleArchiveExtractor` under strict `SafeZipGuard` caps. |
| **R4** | API v3 additions accidentally breaking frozen `v1.0.0` / `v1.1.0` / `v1.2.0` `.afmod` modules | High | Low | All SDK v3 methods on `AsaBridgeContext` & `AsaModuleEntry` MUST be Java `default` methods; CI downloads immutable `.afmod` binaries from GitHub Releases `v1.0.0`, `v1.1.0`, and `v1.2.0` and validates them on every run. |
| **R5** | False-positive `TECHNICALLY_BLOCKED` on ordinary commercial / Play Store apps | High | Low | Maintain strict `SignalConfidence.INDICATION` vs `VERIFIED_BARRIER` separation with mandatory negative unit tests proving Play Store/commercial/multi-split/native `.so` hints NEVER trigger `TECHNICALLY_BLOCKED`. |
| **R6** | Crash-Loop Safe-Mode mis-triggering if user closes app quickly within <3s of launch | Medium | Medium | Only count a boot as an abnormal crash if `onActivityDestroyed()` did NOT run cleanly AND the process exited with the boot marker still active, requiring `>= 2` consecutive unclean exits before quarantining! |

---

## 6. Acceptance Criteria (`AC-17` .. `AC-28`, Extending `AC-01` .. `AC-16`)

| ID | Criterion | Verification Method |
|---|---|---|
| **AC-01..AC-16** | All `v1.0.0`, `v1.1.0`, and `v1.2.0` acceptance criteria remain 100% green | CI regression suite + frozen release artifacts |
| **AC-17** | Offline `.apk`, `.apks`, and `.xapk` Clean Baseline ingestion works without pre-installing target, rejecting ZipSlip/ZipBomb/mismatched splits | `BundleArchiveExtractorTest` + CLI/CI E2E |
| **AC-18** | `AsaBridge SDK v3` & `AsaModulePreferences` persist overlay/module settings atomically across target restarts (256 KB cap, corrupt-JSON recovery) while preserving frozen `v1.0.0`/`v1.1.0`/`v1.2.0` modules | `AsaModulePreferencesTest` + frozen `.afmod` CI E2E |
| **AC-19** | Crash-Loop Safe-Mode Guard quarantines a crashing managed module after 2 consecutive unclean startup crashes so host target remains bootable, with clean recovery/reset | `SafeModeGuardTest` + instrumentation/Robolectric test |
| **AC-20** | Declarative Overlay SDK v2 persists control values & pill position, snaps to safe viewport edges, adapts to landscape dual-pane, and displays live diagnostics/Safe-Mode tab with zero `SYSTEM_ALERT_WINDOW` | Robolectric/Emulator UI test + Final Hardware Test |
| **AC-21** | `:asa-bridge-native` passes 50,000-command concurrent stress test under **AddressSanitizer + UndefinedBehaviorSanitizer** with zero leaks, zero UB, and `ASA_NATIVE_ABI_VERSION = 1` compatibility | CI C++17 ASan/UBSan harness |
| **AC-22** | Ed25519-signed `.aftarget` Target Registry Packs verify, reject tampering & prohibited scopes, and dynamically register external targets in both Launcher and CLI | `SignedTargetPackTest` + CLI E2E |
| **AC-23** | `asa-cli v2` (`scaffold-module`, `sign-target-pack`, `verify-target-pack`, `inspect-target`, `patch-afmod`) works end-to-end offline | CI CLI E2E |
| **AC-24** | Per-target Module Preset Profiles & Launcher `v2.0.0` search/filter UI operate cleanly with zero terminal clutter | `ModuleProfileStoreTest` + Robolectric UI test |
| **AC-25** | Automated JVM + C++ ASan/UBSan + Robolectric/Emulator test suite passes in GitHub Actions with `0` unverified claims | CI test XML & benchmark report |
| **AC-26** | Security invariants hold: `0 INTERNET`, `0 QUERY_ALL_PACKAGES`, `0` launcher code execution, `0` hardcoded external apps, `0` bypass of DRM/integrity/billing/auth/server/multiplayer | CI `aapt2` + grep + security test suite |
| **AC-27** | Cryptographic Zero-Rebuild Proof holds for `AsaForge-v2.0.0-rc1-official.apk` across all sample `.afmod`, AC-16 external `.afmod`, and `.aftarget` packs | CI Stage 1 vs Stage 2 SHA-256 assertion |
| **AC-28** | **Single Final Physical Hardware Acceptance Test** passes on Android 16 ARM64 non-root device (`v1.2.0 -> v2.0.0-rc1` in-place update, `.apks` direct import, persistent overlay preferences across restart, Safe-Mode indicator, AC-16 external app, `Sandbox Lua` + `dumpsys gfxinfo`/`meminfo`) | Consolidated Final Hardware Checklist (`v2.0.0-rc1`) |

---

## 7. Single Consolidated Final Physical Hardware Acceptance Test (`v2.0.0-rc1`)

No manual phone testing will be requested during Batches B1–B8. Once all batches pass automated CI verification, Asa Forge will deliver **one complete `v2.0.0-rc1` package** into `/sdcard/Download/asa_forge_v2.0.0-rc1/` containing:
- `AsaForge-v2.0.0-rc1-official.apk` (`versionCode=200`, `CN=Asa Forge Official` — updates `v1.2.0` in-place!)
- `sandbox-lua-unpatched.apk`, `sandbox-split-unpatched.apks`, `offline-notes-unpatched.apk`
- Signed `offline-notes.aftarget` pack + all API v1/v2/v3 `.afmod` modules
- `V2_TEST_AND_BENCHMARK_REPORT.md` (full automated JUnit, ASan/UBSan, Robolectric/Emulator, and benchmark numbers)
- `KNOWN_ISSUES.md` (honest accounting of any blocked, deferred, or hardware-only items)

### Consolidated 1-Pass Physical Device Checklist (5 Minutes Total)
1. **In-Place Upgrade**: Install `AsaForge-v2.0.0-rc1-official.apk` over `v1.2.0` (verify all baselines, modules, and local signer preserved).
2. **Offline `.apks` Direct Import**: Import `sandbox-split-unpatched.apks` via SAF without reinstalling, verify 3-split baseline lock.
3. **Signed `.aftarget` + AC-16 External App**: Import signed `offline-notes.aftarget`, patch `Offline Notes` with `mod-notes-accessibility`, verify accessible UI + overlay persistence across force-close & relaunch.
4. **Native Lua 5.4 + Overlay v2 Persistence & Landscape**: Launch patched `Sandbox Lua`, toggle/slide values inside `ASA FORGE OVERLAY`, drag `AF • 2` pill, rotate to landscape (dual-pane), force-close & reopen -> verify toggled values & pill position persisted + inspect `Diagnostics` tab inside overlay.
5. **Telemetry Capture**: Capture live HUD / `dumpsys gfxinfo` & `dumpsys meminfo` -> sign off and publish GitHub Release **`v2.0.0`**.
