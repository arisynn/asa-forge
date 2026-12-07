---
name: asa-forge-mod-author
description: Deterministic workflow for AI coding agents and developers to inspect an Android APK, verify AsaGuard eligibility, and author, sign, and verify compliant .aftarget descriptors and .afmod v2 modules for Asa Forge v2.0.0 without rebuilding the launcher.
---

# Asa Forge Mod Authoring Skill (`.aftarget` & `.afmod`)

Use this skill whenever asked to create a Target Descriptor (`.target.json` / `.aftarget`) or a modular extension (`.afmod`) for Asa Forge v2.0.0+.

---

## 1. Hard Compliance Rules (Fail-Closed)

Before writing any code or descriptor, enforce every rule below without exception:

1. **Zero Hardcoding in Core:** Never add third-party app package names, game-specific validators, or game-specific asset checks into `asa-core`, `asa-guard`, `asa-module`, `asa-launcher`, `asa-bridge-runtime`, or `asa-bridge-native`. All third-party target definitions live strictly outside the launcher as external `.target.json` / `.aftarget` + `.afmod`.
2. **Never Spoof Authorization:** Set `authorization.basis` honestly:
   - `SELF_OWNED_SANDBOX` (apps owned by the user/project)
   - `OPEN_SOURCE_PERMISSIVE` (verified open-source license: GPL, MIT, Apache-2.0, MPL-2.0, BSD, etc.)
   - `EXPLICIT_OWNER_AUTHORIZATION` (explicit permission from the app owner)
   - `UNVERIFIED_THIRD_PARTY` (unverified closed-source retail app — **stop patching** and report `AUTHORIZATION_REQUIRED`; never claim `OPEN_SOURCE_PERMISSIVE` falsely).
3. **Never Implement Prohibited Scopes:** Refuse `MONETIZATION_BILLING`, `PAID_CONTENT_BYPASS`, `AUTH_SERVER_MANIPULATION`, `MULTIPLAYER_CHEAT`, and `DRM_INTEGRITY_BYPASS`. Only implement local scopes:
   - `LOCAL_GAMEPLAY`, `LOCAL_ITEMS_INVENTORY`, `UI_CUSTOMIZATION`, `PERFORMANCE_OPTIMIZATION`, `ACCESSIBILITY`, `OFFLINE_QOL`.
4. **Never Bypass Integrity/DRM:** Do not patch signature checks, anti-tamper checks, or online/billing flows.
5. **Zero Launcher Rebuild:** Adding a new target or module must NEVER require modifying or rebuilding `asa-launcher`.

---

## 2. Step-by-Step AI Agent Workflow

### Step 1 — Read or Generate the APK Inspection Report

Prefer reading the user's exported Asa Forge inspection report (`*_inspect.md` or `*_inspect.txt`), or generate one read-only using `AsaForgeCli`:

```bash
AsaForgeCli inspect --export-md target_inspect.md /path/to/apk_or_splits_dir
```

Extract and record these facts before designing anything:
- `packageName`, `versionName`, `versionCode`
- `allAbis` (`arm64-v8a`, etc.) and `splits.size` (`multiSplitSupported = splits.size > 1`)
- `detectedEngines` (`Android JVM / DEX`, `libGDX`, `Unity (IL2CPP)`, `Flutter`, etc.)
- `appComponentFactory` (delegation is automatic via `AsaBridgeComponentFactory`)
- `moddingSurface.readabilityStatus` (`Readable / Unobfuscated` vs `R8/ProGuard`)
- `moddingPotential.candidates` (static local gameplay/UX candidates with evidence, feasibility, difficulty, crash risk, confidence, and locality status — treat strictly as static hypotheses until runtime-verified!)
- `moddingPotential.excludedSystems` (strictly separated billing/monetization, authentication/server, and integrity/DRM findings — never touch!)
- `moddingSurface.notableClasses` (exact class names, field names, and method names owned by the app)
- `moddingSurface.notableConfigAssets` (config/script assets if any)

**Decision Gate:**
- If authorization is unverified third-party OR runtime integrity barriers exist -> stop and report honestly.
- If DEX is readable (or source code is public/open-source) and authorization is valid -> proceed to Step 2.

---

### Step 2 — Author & Validate `<app>.target.json` -> `<app>.aftarget`

Create `<app>.target.json` conforming strictly to `TargetRegistryStore` Schema v1:

```json
{
  "schemaVersion": 1,
  "packageName": "<exact packageName>",
  "displayName": "<Human Display Name>",
  "shortName": "<Short Name>",
  "kindLabel": "<e.g. Open-Source Game | Open-Source App>",
  "engineFamily": "<e.g. ANDROID_JVM | LIBGDX_JAVA_ANDROID>",
  "hostContract": "JVM_APP_COMPONENT_FACTORY",
  "distributionChannel": "DIRECT_APK",
  "commercial": false,
  "authorization": {
    "basis": "OPEN_SOURCE_PERMISSIVE",
    "reference": "<License & verifiable repository URL>"
  },
  "technicalProfile": {
    "requiredAbis": ["arm64-v8a"],
    "minTargetVersionCode": 1,
    "maxTargetVersionCode": 999999,
    "multiSplitSupported": true,
    "supportsLuaHost": false,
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
  "verifiedBarriers": [],
  "description": "<Concise factual summary>",
  "showInLauncherSwitcher": true
}
```

Validate and sign:

```bash
AsaForgeCli validate-target-descriptor <app>.target.json
AsaForgeCli sign-target-pack <app>.target.json <priv.pkcs8.der> <pub.spki.der> <app>.aftarget
AsaForgeCli inspect-target [--allow-unpinned-test-key] --target-descriptor <app>.aftarget <apk_or_splits>
```

Confirm output shows `TargetStatus: SUPPORTED | CanPatch: true` before continuing.

---

### Step 3 — Implement the Module (`AsaModuleEntry`)

Implement `com.asaforge.bridge.sdk.AsaModuleEntry` (compile against `asa-bridge-sdk` as `compileOnly`):

- **`onModuleInit(AsaBridgeContext ctx)`**: lightweight state setup, read `ctx.getPreferences()` or `ctx.readDefaultConfigJson()`, never touch UI or block startup.
- **`onCreateMenuView(Activity activity, AsaBridgeContext ctx)` & `getMenuTitle()`**:
  - Asa Forge automatically attaches the **official AF logo floating button** to every patched app (zero `SYSTEM_ALERT_WINDOW`, zero boilerplate pill needed).
  - Return ANY custom Android `View` (custom layout, styling, tabs, controls, Canvas) from `onCreateMenuView(...)` to fully customize the floating menu content!
  - Or return `null` and call `ctx.registerDeclarativeOverlay(json)` if you prefer schema-driven JSON controls.
  - Call `ctx.dismissFloatingMenu()` anytime to collapse the menu back to the official AF logo button.
- **`onActivityResumed(Activity activity, AsaBridgeContext ctx)`**: lightweight lifecycle sync (do NOT attach duplicate floating pills when implementing `onCreateMenuView`).
- **`onActivityDestroyed(Activity activity)`**: clear Activity references and handlers to prevent leaks.
- **Thread safety**: If mutating game-engine state (e.g., libGDX), dispatch mutations onto the engine's render/update thread (e.g., `Game.runOnRenderThread(Callback)` via dynamic `Proxy`) rather than mutating directly on the Android main UI thread.
- **Fault isolation**: Wrap every reflective lookup and hook invocation in `try/catch (Throwable)` and report errors via `ctx.logError(...)`. Unhandled crashes trip **Safe Mode Recovery**.
- **Native `.so` (optional)**: If shipping native ARM64 code, link with `-Wl,-z,max-page-size=16384` (16 KB ELF alignment required on Android 15/16) and ensure zero filename collision with existing target `.so` files or `libasa_bridge_native.so`.

Reference implementations in this repo:
- Multi-split open-source game (libGDX + Activity-scoped floating UI): `external-demo/mod-spd-toolkit/`
- Single-APK pure-JVM app: `external-demo/mod-notes-accessibility/`
- Lua / Native C-ABI API v2/v3 modules: `sample-modules/`

---

### Step 4 — Compile DEX, Package `.afmod` v2, and Sign

1. Compile Java/Kotlin classes against `android.jar` + `asa-bridge-sdk` (`compileOnly`).
2. Convert bytecode to DEX (`--min-api 28`) using `d8`.
3. Build signed `.afmod` v2:

```bash
AsaForgeCli build-afmod-v2 \
  --scopes LOCAL_GAMEPLAY,UI_CUSTOMIZATION,OFFLINE_QOL \
  --compat-versions any \
  --max-api 3 \
  <moduleId> \
  <Display_Name_With_Underscores> \
  <version> \
  <versionCodeInt> \
  <targetPackageName> \
  <fully.qualified.EntryClass> \
  <classes.dex> \
  <arm64.so_or_-> \
  <default-config.json_or_-> \
  <lua_dir_or_-> \
  <assets_dir_or_-> \
  <capabilities_csv_or_-> \
  <priv.pkcs8.der> \
  <pub.spki.der> \
  <out.afmod>
```

**CRITICAL CHECK:** Always pass `--compat-versions any` (or include the exact target `versionCode` CSV). Omitting `--compat-versions` defaults to `[1, 2]` and will fail `PrePackagingValidator` on higher target version codes.

---

### Step 5 — Mandatory Pre-Flight Dry-Run Verification

Never hand an unverified `.afmod` to the user. Run all 3 checks first:

```bash
# 1. Verify .aftarget signature & schema
AsaForgeCli verify-target-pack [--allow-unpinned-test-key] <app>.aftarget

# 2. Verify .afmod Ed25519 signature, SHA-256 payload hashes, & schema v2
AsaForgeCli verify-afmod [--allow-unpinned-test-key] <out.afmod>

# 3. Dry-run full multi-split patch & Google apksig verification
AsaForgeCli patch-afmod \
  [--allow-unpinned-test-key] \
  --target-descriptor <app>.aftarget \
  <target_apk_or_splits_dir> \
  <asa-bridge-runtime.dex> \
  <tmp_out_dir> \
  <tmp_signer.p12> \
  <out.afmod>
```

Verify output contains:
- `AFTARGET_VERIFIED_OK`
- `AFMOD_VERIFIED_OK`
- `AFMOD_PATCH_SUCCESS` and `ApkVerifierOK: true`

### Optional: Targeted APK Entry Operations (`addEntries`, `replaceEntries`, `removeEntries` — v2.2.3+)

To add new files, replace existing files, or remove files at exact relative destination paths in `base.apk` or any split APK during patching, use `build-afmod-v2` flags:

```bash
AsaForgeCli build-afmod-v2 \
  --add-entry assets/custom/balance.json=./balance.json \
  --add-entry split_config.arm64_v8a.apk::res/raw/extra.bin=./extra.bin \
  --replace-entry assets/config/default.json=./patched_default.json \
  --remove-entries assets/banners/old_promo.png,split_config.arm64_v8a.apk::res/raw/unused_clip.ogg \
  ...
```

Or pass `--entry-ops-json ./entry_ops.json` for structured authoring.

- Exact relative paths in any APK directory or archive root are supported (not limited to internal module asset folders), while path traversal (`..`, `.`, `//`, `\`, `:`), wildcards (`*`, `?`), control chars, duplicates, cross-module collisions, and >100 `removeEntries` are rejected.
- Stale APK signature metadata (`META-INF/MANIFEST.MF`, `*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `stamp-cert-sha256`) and Asa Forge managed metadata (`assets/asaforge/*.json`) cannot be written via `addEntries`/`replaceEntries`; Asa Forge strips old signatures and re-signs all patched APKs.
- Type-specific validation applies automatically: DEX magic & 4B alignment, ARM64 16 KB ELF alignment, binary AXML & `packageName` match (with automatic `AsaBridgeComponentFactory` delegation), `resources.arsc` header, and UTF-8 JSON syntax.
- All entry operations are Ed25519-signed in `manifest.json`, previewed before patching and audited after patching in Asa Launcher UI and `assets/asaforge/patch-manifest.json` (schema v2) with SHA-256 verification and automatic rollback on failure.

---

## 3. Anti-Bug Checklist

- [ ] Target `packageName` matches `AndroidManifest.xml` character-for-character.
- [ ] `--compat-versions any` (or exact target `versionCode`) passed to `build-afmod-v2`.
- [ ] `minTargetVersionCode` <= target `versionCode` <= `maxTargetVersionCode` in `.target.json`.
- [ ] `requiredAbis` matches target APK ABIs (`[]` for `noarch` pure-DEX apps, `["arm64-v8a"]` for ARM64 native apps).
- [ ] `multiSplitSupported: true` when target has > 1 APK split.
- [ ] All module scopes are a subset of the target's `allowedScopes` and contain zero `ProhibitedScope` values.
- [ ] Every UI attach uses Activity `decorView.post(...)` with `isFinishing()` / `isDestroyed()` guards (no `SYSTEM_ALERT_WINDOW`).
- [ ] Every game-engine mutation executes on the engine's render/update thread.
- [ ] Dry-run `patch-afmod` passed with `ApkVerifierOK: true` before delivery.
