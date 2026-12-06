# Asa Forge — Platform Vision, Native Runtime Expansion & Dynamic Target Registry Plan (`docs/ASA_FORGE_NATIVE_RUNTIME_PLAN.md`)

> **Repository**: `https://github.com/arisynn/asa-forge.git`  
> **Reference Baseline**: `v1.0.0` (`5096043`) -> `v1.1.0` (`910ea7c`, CI PASS `24/24` tests, pending Android 16 device verification) -> `v1.2.0` (Dynamic Target Registry Plan)  
> **Author / Maintainer**: Karisyono (`arisyn@outlook.co.id`)  
> **Target Environment**: Android 16 ARM64 (`compileSdk=36`, `targetSdk=36`, `minSdk=28`, non-root, 16 KB ELF alignment, offline-first)  
> **Plan Status**: **APPROVED — PHASE 7 (`v1.2.0`) DYNAMIC TARGET REGISTRY (Executing after closing `v1.1.0` hardware gate)**

---

## 0. Clarified Platform Vision & Scope Charter

**Asa Forge** (*"Beyond the original."*) is a **general-purpose modular Android patching platform**, **NOT** a sandbox-only patcher.

### 0.1 Core Principles
1. **No Blanket Commercial / Play Store Rejection**: Being commercial, closed-source, or distributed through the Play Store is **never** by itself a reason to mark an application as `NO-GO`. Eligibility is determined strictly by three orthogonal axes:
   - **Technical Compatibility** (ABI, SDK, 16 KB ELF, split topology, host contract/entry point, collision safety),
   - **Authorization & Legal/Owner Basis** (self-owned, open-source/permissive, explicit authorization, or verified local modding policy), and
   - **Modification Scope** (strictly within allowed local/offline domains, never crossing prohibited boundaries).
2. **Preserve Every Technical Safeguard**: General-purpose extensibility must **never** weaken:
   - APK signing & verification (`apksig` v2/v3),
   - `.afmod` cryptographic integrity (SHA-256 per payload + Ed25519 publisher signature + live publisher trust re-verification),
   - Pre-packaging compatibility validation (target package, `versionCode`, ABI, API version negotiation, host base+split `.so` collision rejection),
   - Clean Baseline Vault & same-signer APK Rollback Vault, and
   - Zero `INTERNET` permission + zero module code execution inside `AsaLauncher`.
3. **Zero Hardcoded Per-Target Code Paths**: Supporting a new application must require **zero hardcoded package constants in launcher UI or `asa-core`**. Applications are described via a flexible, data-driven **Target Registry**.

### 0.2 Allowed vs. Prohibited Modification Scopes

| Category | Scope ID | Description | Policy |
|---|---|---|---|
| **In-Scope** | `LOCAL_GAMEPLAY` | Modifikasi gameplay lokal / offline simulation parameters & local rules | **ALLOWED** |
| **In-Scope** | `LOCAL_ITEMS_INVENTORY` | Item & inventory lokal (offline spawner, inventory QoL, local crafting helpers) | **ALLOWED** |
| **In-Scope** | `UI_CUSTOMIZATION` | Kustomisasi UI (declarative overlay, HUD layout, themes, visual tweaks) | **ALLOWED** |
| **In-Scope** | `PERFORMANCE_OPTIMIZATION` | Optimasi performa (frame pacing, telemetry diagnostics, local render tuning) | **ALLOWED** |
| **In-Scope** | `ACCESSIBILITY` | Aksesibilitas (font scaling, high contrast, simplified controls, assistive HUD) | **ALLOWED** |
| **In-Scope** | `OFFLINE_QOL` | Offline quality-of-life modifications (simulation speed, convenience tools, backup/rollback) | **ALLOWED** |
| **Out-of-Scope** | `MONETIZATION_BILLING` | Manipulasi monetisasi, IAP, atau billing | **HARD PROHIBITED** |
| **Out-of-Scope** | `PAID_CONTENT_BYPASS` | Bypass konten berbayar / entitlement spoofing | **HARD PROHIBITED** |
| **Out-of-Scope** | `AUTH_SERVER_MANIPULATION` | Manipulasi autentikasi, token, atau komunikasi server | **HARD PROHIBITED** |
| **Out-of-Scope** | `MULTIPLAYER_CHEAT` | Cheat multiplayer / keunggulan kompetitif online | **HARD PROHIBITED** |
| **Out-of-Scope** | `DRM_INTEGRITY_BYPASS` | Bypass DRM, Play Integrity, anti-tamper, atau pemeriksaan integritas | **HARD PROHIBITED** |

> **Hard Invariant**: Out-of-scope categories are enforced unconditionally by `AsaGuard`. No Target Registry entry, user toggle, or trusted Ed25519 publisher key may authorize any `HARD PROHIBITED` scope.

### 0.3 Five-State Target Status Taxonomy (Replacing Blanket `NO-GO`)

Asa Forge **never** collapses distinct failure modes into a single vague `NO-GO`. Every target evaluation returns a structured **`TargetEvaluationReport`** with a primary `TargetStatus` plus per-axis reason codes:

| `TargetStatus` | Meaning | Can Inspect? | Can Patch? | Resolution Path |
|---|---|---|---|---|
| **`SUPPORTED`** | Technically compatible, authorization satisfied, requested scopes are in-scope, and no unbypassable integrity barrier detected. | Yes | **Yes** | Ready for Clean Baseline capture, packaging, & rollback. |
| **`UNSUPPORTED`** | No compatible Target Registry adapter or runtime host contract exists yet (e.g., unsupported engine/scripting VM, custom native bootstrap without host contract, or unregistered package not yet profiled). | Yes | No | Add a declarative Target Descriptor / runtime host adapter without rewriting launcher core. |
| **`INCOMPATIBLE`** | Target or selected modules fail concrete technical checks (missing `arm64-v8a`, `minSdk`/16 KB ELF violation, `versionCode` mismatch, API version range mismatch, or host base/split `.so` collision). | Yes | No | Update module target version/ABI/API range or resolve `.so` naming collision. |
| **`AUTHORIZATION_REQUIRED`** | Target is inspectable and has no unbypassable technical barrier in the requested in-scope domain, but lacks an explicit authorization basis in the Target Registry (commercial/Play Store status alone maps here or to technical analysis — never automatically to `TECHNICALLY_BLOCKED`). | Yes | No | Obtain/record explicit authorization basis (owner license, open-source license, or authorized target descriptor). |
| **`TECHNICALLY_BLOCKED`** | Concrete technical/security barrier that Asa Forge refuses to bypass: active APK signature/integrity self-verification (`bpk`/anti-tamper/Play Integrity), DRM-locked encrypted binary/assets, server-authoritative/multiplayer-only logic, or module requesting a `HARD PROHIBITED` scope. | Yes (Read-Only) | **No (Refused)** | Requires an authorized unencumbered build or official host SDK integration; Asa Forge will not bypass integrity/DRM. |

#### Concrete Illustration (Why Differentiation Matters)
Consider four distinct real-world cases under this taxonomy:
1. **Self-owned `com.asaforge.sandbox.lua`**: `SUPPORTED` (technical compatibility OK + `SELF_OWNED` authorization + `LOCAL_GAMEPLAY`/`UI_CUSTOMIZATION` in-scope).
2. **An open-source offline Android game (ARM64, no integrity lock) with no `.afmod` adapter yet**: `UNSUPPORTED` (NOT `NO-GO` — just needs a Target Descriptor / module targeting its `versionCode`).
3. **A commercial Play Store single-player offline app with no anti-tamper lock and compatible ARM64 manifest, without explicit owner authorization**: `AUTHORIZATION_REQUIRED` (NOT `TECHNICALLY_BLOCKED` just because it is commercial or from Play Store!).
4. **An integrity-protected game with native signature/asset checks (e.g., `com.ctugames.km2`)**: **Multi-factor report**:
   - Primary status: **`TECHNICALLY_BLOCKED`** (native integrity verification / anti-tamper on re-signed APK, which Asa Forge refuses to bypass),
   - Secondary factors: **`UNSUPPORTED`** (no explicit host Lua 5.4 contract exposed) + **`AUTHORIZATION_REQUIRED`** (proprietary third-party title without integration license) — **NOT** blocked merely for being commercial or from Play Store.

---

## 1. Re-Evaluation of `v1.1.0` Plan (`Phases 0–6`) Against Clarified Vision

All 8 previously approved technical revisions remain valid and are **100% preserved**:
1. Android 16 `ClassLoader.getResourceAsStream` hardware verification gate before removing legacy delegate fallback.
2. Single-owner Lua 5.4.7 linkage (`libasa_bridge_native.so` stays Lua-header-free).
3. Lua memory budget (`4 MB` `lua_Alloc`), restricted stdlib, instruction hook (`LUA_MASKCOUNT`), and honest native crash isolation documentation.
4. Per-module `negotiatedApiVersion` + testing against real frozen `v1.0.0` `.afmod` artifacts.
5. Live publisher trust re-verification on every packaging run.
6. Queue TTL timeout, cancellation, per-module capability enforcement, and separated `onModuleInit` / `onHostReady` / `onHostDetached` lifecycles.
7. Ephemeral test keys for routine Dev/CI; official keys restricted to protected releases.
8. Strict separation of CI vs. real Android 16 ARM64 hardware verification.

### 1.1 Phase-by-Phase Re-Evaluation Audit

| Phase | Current `v1.1.0` Status (`910ea7c`) | Alignment With General-Purpose Vision | Identified Gap to Fix in Phase 7 (`v1.2.0`) |
|---|---|---|---|
| **Phase 0 — Architecture Hardening** | **Implemented & CI PASS (`24/24` tests)** | Strong foundation (`DelegateFactoryResolver`, `AfmodApiNegotiator`, `PrePackagingValidator`, base+split `.so` collision guard). | `TargetAuthorizationPolicy` is still binary (`AUTHORIZED_SANDBOX` vs `READ_ONLY_INSPECT`) with a hardcoded `BUILTIN_PROFILES` list; `AndroidManifest.xml` `<queries>` requires editing for every new installed package. |
| **Phase 1 — Native Bridge SDK** | **Implemented & CI PASS** | **Fully aligned.** `asa_native_abi.h` (Apache-2.0) and `libasa_bridge_native.so` (MPL-2.0) are completely target-agnostic and game-agnostic. | None — keep ABI v1 stable and backward-compatible. |
| **Phase 2 — Lua 5.4 Host Adapter** | **Implemented & CI PASS** | **Fully aligned.** `FrameCommandQueue` + `asa_lua_host_helper.hpp` decouple Lua VM ownership from Asa Bridge. | Future-proof host adapter interface metadata (`hostContractType`) so non-Lua apps (pure JVM UI/accessibility/QoL targets) don't require Lua host capability. |
| **Phase 3 — `.afmod` v2 Format** | **Implemented & CI PASS** | Mostly aligned (`DEX`, `NATIVE_LIB`, `CONFIG`, `LUA`, `ASSET`, Ed25519 + SHA-256). | `.afmod` manifest currently declares `requestedCapabilities` (technical APIs) but does **not** yet declare `modificationScopes` (`LOCAL_GAMEPLAY`, `UI_CUSTOMIZATION`, `ACCESSIBILITY`, etc.) for automated scope validation. |
| **Phase 4 — Declarative Overlay SDK** | **Implemented & CI PASS** | **Fully aligned.** `AsaDeclarativeOverlayHost` is 100% schema-driven, Activity-scoped (zero `SYSTEM_ALERT_WINDOW`), and game-agnostic — directly serves `UI_CUSTOMIZATION`, `ACCESSIBILITY`, and `OFFLINE_QOL`. | None — verify live on Android 16 hardware first. |
| **Phase 5 — `:targets:sandbox-lua` & 2 `.afmod`s** | **Implemented & CI PASS** (standalone verified on Android 16; patched test ready via `versionCode=111`) | **Aligned as reference validation target**, not as the platform's ceiling. Proves C++17 + Lua 5.4.7 + Declarative Overlay + multi-module communication end-to-end. | Keep `:targets:sandbox-basic`, `:targets:sandbox-split`, and `:targets:sandbox-lua` as **built-in CI & hardware reference targets** inside the new dynamic Target Registry. |
| **Phase 6 — CI, Key Separation & Benchmarks** | **Implemented & CI PASS (`#47715262097`)** | **Fully aligned** (pending real Android 16 hardware exit gate per Revision #8). | Remove game-specific `WildDarknessReadOnlyValidator` / `BPK_ASSET` / `LIB_GAME_ARM64` coupling from generic `asa-core` `ApkInspector` and replace with pluggable, generic **Integrity Signal Detectors** + Target Registry rules. |

---

## 2. Flexible Target Registry Architecture (Phase 7 — `v1.2.0`)

To transition Asa Forge cleanly from hardcoded sandbox profiles to a **general-purpose modular Android patching platform** without rebuilding `v1.1.0` from scratch:

```mermaid
flowchart TB
    subgraph Discovery["Target Discovery (Zero Hardcoded Packages)"]
        BUILTIN["Built-in Reference Registry<br/>(sandbox-basic, sandbox-split, sandbox-lua)"]
        USER_REG["Local Target Registry Store<br/>(filesDir/targets/*.target.json — SAF Import / Add)"]
        SAF_APK["Offline APK / .apks Import (SAF)<br/>(Inspect ANY APK without &lt;queries&gt;!)"]
        LAUNCHER_Q["Optional Installed Launcher App Picker<br/>(Standard MAIN/LAUNCHER &lt;queries&gt;)"]
    end

    subgraph Evaluation["AsaGuard + AsaCore Target Evaluation Pipeline"]
        INSPECT["Generic ApkInspector<br/>(Manifest, Splits, ABIs, 16KB ELF, Signer, Generic Integrity Signals)"]
        REG["TargetRegistryResolver<br/>(Merges Built-in + User Descriptors)"]
        POLICY["TargetEligibilityEvaluator<br/>(Technical Compat x Authorization x Scope Policy)"]
        STATUS["TargetEvaluationReport<br/>(SUPPORTED | UNSUPPORTED | INCOMPATIBLE | AUTHORIZATION_REQUIRED | TECHNICALLY_BLOCKED)"]
        INSPECT --> POLICY
        REG --> POLICY
        POLICY --> STATUS
    end

    subgraph Packaging["Existing Hardened v1.1.0 Pipeline (Unchanged Core)"]
        VAL["PrePackagingValidator<br/>(Checks TargetStatus == SUPPORTED + Scope + Trust + .so Collisions)"]
        PKG["MultiModulePackager + CleanBaselineVault + RollbackVault"]
        VAL --> PKG
    end

    BUILTIN --> REG
    USER_REG --> REG
    SAF_APK --> INSPECT
    LAUNCHER_Q --> INSPECT
    STATUS -->|Only if SUPPORTED| VAL
```

### 2.1 Data-Driven `TargetDescriptor` Schema (`*.target.json`)

Every target (including built-in sandboxes and newly added apps) is described by one uniform, versioned JSON schema (`schemaVersion = 1`):

```json
{
  "schemaVersion": 1,
  "packageName": "com.example.offlinegame",
  "displayName": "Example Offline RPG",
  "shortName": "Example RPG",
  "engineFamily": "ANDROID_JVM",
  "hostContract": "JVM_APP_COMPONENT_FACTORY",
  "distributionChannel": "PLAY_STORE_OR_DIRECT",
  "authorization": {
    "basis": "EXPLICIT_OWNER_AUTHORIZATION",
    "reference": "Written modding license / open-source SPDX / self-owned",
    "verifiedLocally": true
  },
  "technicalProfile": {
    "requiredAbis": ["arm64-v8a"],
    "minTargetVersionCode": 100,
    "maxTargetVersionCode": null,
    "multiSplitSupported": true,
    "requiresNativeBridge": false
  },
  "allowedScopes": [
    "LOCAL_GAMEPLAY",
    "LOCAL_ITEMS_INVENTORY",
    "UI_CUSTOMIZATION",
    "PERFORMANCE_OPTIMIZATION",
    "ACCESSIBILITY",
    "OFFLINE_QOL"
  ],
  "knownTechnicalBarriers": []
}
```

### 2.2 Evaluation Decision Algorithm (`TargetEligibilityEvaluator`)

Evaluation runs deterministically in strict precedence order (so every reason is transparently reported, never hidden):

> **Approved Phase 7 Security & Accuracy Refinements**:
> 1. **Indication vs. Verified Barrier (Zero False-Positive `NO-GO`)**: `IntegritySignalScanner` MUST classify every detected signal with explicit `SignalConfidence`:
>    - **`INDICATION`** (heuristic / advisory — e.g., presence of Play Billing library classes, common obfuscation patterns, Play Store distribution, or generic native `.so` libraries): surfaced as a transparent informational note, **NEVER triggers `TECHNICALLY_BLOCKED` on its own**.
>    - **`VERIFIED_BARRIER`** (verified unbypassable barrier — e.g., explicit verified runtime APK-signature self-check / anti-tamper barrier or confirmed DRM-encrypted executable): triggers `TECHNICALLY_BLOCKED` with exact verifiable evidence.
> 2. **`modificationScopes` Is Declarative Policy Metadata, NOT a Code Security Proof**: A module declaring `modificationScopes: ["UI_CUSTOMIZATION"]` is **never** trusted as cryptographic proof of what its bytecode/native code does. Target identity (`packageName`), target authorization basis, Ed25519 publisher signature & live trust store, `versionCode`/ABI/API compatibility, and base+split `.so` collision checks are **always enforced independently**.

1. **Out-of-Scope Enforcement (Highest Priority -> `TECHNICALLY_BLOCKED`)**:
   - If any selected `.afmod` declares or requests a `HARD PROHIBITED` scope (`MONETIZATION_BILLING`, `PAID_CONTENT_BYPASS`, `AUTH_SERVER_MANIPULATION`, `MULTIPLAYER_CHEAT`, `DRM_INTEGRITY_BYPASS`), reject immediately as `TECHNICALLY_BLOCKED` with explicit reason.
2. **Verified Technical Barrier Inspection (`TECHNICALLY_BLOCKED`)**:
   - Generic `IntegritySignalScanner` inspects the APK read-only and separates `INDICATION` warnings from `VERIFIED_BARRIER` findings. Only `VERIFIED_BARRIER` findings (never heuristics, never `distributionChannel = PLAY_STORE`, never commercial status) trigger `TECHNICALLY_BLOCKED`.
3. **Target Registry & Host Contract Check (`UNSUPPORTED`)**:
   - If no `TargetDescriptor` exists for `packageName`, OR `hostContract == NONE` while modules require a native/Lua host contract (`LUA_HOST_ADAPTER` / `ASA_NATIVE_ABI`), return `UNSUPPORTED` with actionable guidance ("Register Target Descriptor or target an app with compatible host contract").
4. **Technical Compatibility Check (`INCOMPATIBLE`)**:
   - Check `arm64-v8a` ABI availability, `versionCode` bounds, 16 KB ELF alignment, API version negotiation (`1..2`), and host base+split `.so` collision scan. Any mismatch returns `INCOMPATIBLE` with exact offending field/file.
5. **Authorization Basis Check (`AUTHORIZATION_REQUIRED`)**:
   - Verify `authorization.basis` is an authorized state (`SELF_OWNED_SANDBOX`, `OPEN_SOURCE_PERMISSIVE`, `EXPLICIT_OWNER_AUTHORIZATION`) AND `allowedScopes` covers all scopes requested by enabled modules.
   - If `authorization.basis == UNVERIFIED_THIRD_PARTY` (and no technical barrier blocked it earlier), return `AUTHORIZATION_REQUIRED` (keeping read-only inspection & compatibility analysis fully available!).
6. **Ready (`SUPPORTED`)**:
   - All technical, scope, and authorization checks passed -> permit Clean Baseline capture, multi-module packaging, signing, and rollback!

### 2.3 Dynamic Target Discovery Without Hardcoding Packages

To support new Android applications cleanly on Android 11–16 while staying **100% offline (`0` `INTERNET`)** and **never requesting broad `QUERY_ALL_PACKAGES`**:

1. **Primary Universal Path — Offline SAF Clean Baseline Import (`.apk` / `.apks`)**:
   - Works for **any** Android application with **zero** `<queries>` manifest changes.
   - User selects a clean APK or `.apks` bundle via Android SAF -> `ApkInspector` inspects it read-only -> `TargetEligibilityEvaluator` displays exact status (`SUPPORTED` / `UNSUPPORTED` / `INCOMPATIBLE` / `AUTHORIZATION_REQUIRED` / `TECHNICALLY_BLOCKED`) + technical summary.
2. **Installed App Discovery Path — Standard Launcher Intent `<queries>`**:
   - Declare standard Android `<intent><action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" /></intent>` inside `<queries>` (Android's documented narrow package-visibility pattern for app managers — NOT `QUERY_ALL_PACKAGES`).
   - Allows users to pick any installed launchable app from a clean searchable "Tambah Target" modal inside Asa Forge, inspect its technical compatibility on the fly, and save a Target Registry entry to `filesDir/targets/`.
3. **Backward Compatibility**:
   - Built-in reference profiles (`sandbox-basic`, `sandbox-split`, `sandbox-lua`) remain pre-seeded in the Target Registry so all existing `v1.0.0` / `v1.1.0` workflows and 24/24 regression tests stay 100% green without modification.
   - Legacy `TargetAuthorizationPolicy.isPatchAuthorized(pkg)` / `assertPatchAuthorized(pkg)` delegates cleanly to `TargetRegistry` + `TargetEligibilityEvaluator` for full backward compatibility.

### 2.4 Refactoring Generic `ApkInspector` (Removing Hardcoded Game Constants)

- Move `WildDarknessReadOnlyValidator`, `BPK_ASSET`, and `LIB_GAME_ARM64` out of core `ApkInspector` constants into a generic **`IntegritySignalDetector`** registry (where integrity indicators like known anti-tamper libraries/assets, Play Integrity classes, or encrypted archive markers are reported as structured `IntegritySignal` records, never tied to a single hardcoded game UI card).
- In `MainActivity.kt`, replace the hardcoded bottom `"The Wild Darkness"` card with a generic **"Target Terdaftar / Mode Inspeksi"** section that renders **any** inspected target alongside its exact color-coded `TargetStatus` pill (`SUPPORTED`, `UNSUPPORTED`, `INCOMPATIBLE`, `AUTHORIZATION_REQUIRED`, `TECHNICALLY_BLOCKED`) and human-readable reason!

---

## 3. Execution Order & Gating

1. **Immediate Gate (Close `v1.1.0` Real Android 16 Hardware Verification First!)**:
   - Test `AsaForge-v1.1.0-official.apk` (`versionCode=111`, commit `910ea7c`) on real Android 16 ARM64 hardware with `com.asaforge.sandbox.lua` + both API v2 `.afmod` modules (`mod-lua-forge-kit` & `mod-lua-vitality`).
   - Verify `DelegateSource: CONFIG_CLASSPATH_RESOURCE`, Declarative Overlay controls, and capture `dumpsys gfxinfo` / `dumpsys meminfo`.
   - Tag and publish GitHub Release `v1.1.0` once hardware gate passes.
2. **Phase 7 (`v1.2.0` — General-Purpose Dynamic Target Registry)**:
   - **7.1 (`asa-guard`)**: Introduce `ModificationScope` (in-scope vs hard-prohibited), `TargetStatus` (5-state enum), `TargetDescriptor`, `TargetRegistryStore` (`filesDir/targets/*.target.json` + built-in seed), and `TargetEligibilityEvaluator`; keep `TargetAuthorizationPolicy` as a backward-compatible facade.
   - **7.2 (`asa-module`)**: Add optional `modificationScopes` field to `.afmod` manifest (schema v2 compatible, defaulting safely for frozen `v1.0.0` modules) + validation rejecting prohibited scopes at parse time.
   - **7.3 (`asa-core`)**: Replace game-specific `WildDarknessReadOnlyValidator` / `BPK_ASSET` constants in `ApkInspector` with generic `IntegritySignalScanner`; update `PrePackagingValidator` & `AsaForgeCli` to evaluate full `TargetEvaluationReport` and report exact `TargetStatus` (`UNSUPPORTED` / `INCOMPATIBLE` / `AUTHORIZATION_REQUIRED` / `TECHNICALLY_BLOCKED`).
   - **7.4 (`asa-launcher`)**: Add dynamic Target Registry UI ("Tambah Target" from installed launchable apps or offline SAF `.apk`/`.apks` + Target Inspector showing exact 5-state status & reason chips, zero hardcoded game card); add narrow `MAIN`/`LAUNCHER` intent `<queries>` (keeping `0` `INTERNET` and `0` `QUERY_ALL_PACKAGES`).
   - **7.5 (Tests & CI)**: Add comprehensive regression suite covering all 5 `TargetStatus` outcomes, commercial/Play Store non-blanket-rejection proof, prohibited-scope hard denial, dynamic `TargetDescriptor` JSON import/persistence, frozen `v1.0.0` + `v1.1.0` backward compatibility, and security audit.

---

## 4. Updated Acceptance Criteria (Extending AC-01..AC-10)

| ID | Criterion | Verification Method |
|---|---|---|
| **AC-01..AC-10** | All `v1.0.0` & `v1.1.0` acceptance criteria remain 100% intact | Existing 24 JUnit tests + C++17 Lua benchmark + Android 16 hardware proof |
| **AC-11** | New targets can be inspected & registered dynamically via `TargetDescriptor` JSON or SAF `.apk`/`.apks` import with **zero hardcoded package edits** in launcher/core | Unit tests + CLI E2E + real Android 16 verification |
| **AC-12** | Commercial / closed-source / Play Store distribution alone NEVER triggers `TECHNICALLY_BLOCKED` or blanket `NO-GO` | Dedicated `TargetEligibilityEvaluatorTest` |
| **AC-13** | Evaluator accurately differentiates `SUPPORTED`, `UNSUPPORTED`, `INCOMPATIBLE`, `AUTHORIZATION_REQUIRED`, and `TECHNICALLY_BLOCKED` with structured reason codes | Dedicated 5-state matrix test suite |
| **AC-14** | Out-of-scope modifications (`MONETIZATION_BILLING`, `PAID_CONTENT_BYPASS`, `AUTH_SERVER_MANIPULATION`, `MULTIPLAYER_CHEAT`, `DRM_INTEGRITY_BYPASS`) are unconditionally rejected regardless of publisher trust or target descriptor | Security negative tests in `asa-guard`, `asa-module`, & `asa-core` |
| **AC-15** | Zero `INTERNET` and zero `QUERY_ALL_PACKAGES` permissions; all cryptographic verification, compatibility checks, and rollback vaults remain intact | CI `aapt2` audit + regression suite |
| **AC-16** | **External Authorized App Integration (Zero Hardcode / Zero Rebuild)**: Integrate one real authorized Android application **outside** the built-in sandboxes (`sandbox-basic`, `sandbox-split`, `sandbox-lua`) purely via Dynamic Target Registry (`.target.json`) + standalone `.afmod` with **zero hardcoded package edits** and **bit-identical Launcher APK SHA-256** | CI E2E + real Android 16 hardware proof |
