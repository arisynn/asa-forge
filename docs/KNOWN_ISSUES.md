# Asa Forge `v2.0.0-rc1` — Known Issues, Scope Boundaries & Hardware Acceptance Checklist

> **Release Candidate**: `v2.0.0-rc1` (`versionCode=200`, CI Run [`#47733186419`](https://github.com/arisynn/asa-forge/actions/runs/47733186419))  
> **Last Updated**: 2026-12-07

---

## 1. Known Issues & Current Technical Limitations

### KI-01 — Physical Android 16 ARM64 Acceptance Pending (Not Yet Hardware-Signed-Off)
- **Status**: `PENDING FINAL HARDWARE ACCEPTANCE TEST`
- **Detail**: All 41 JUnit/Robolectric tests, C++17 ASan+UBSan 50k concurrent stress tests, frozen legacy `.afmod` checks, and Android 14 (API 34 `x86_64`) KVM emulator smoke tests passed in Official CI Run `#47733186419`. However, real **Android 16 ARM64 (16 KB page-size kernel + real touch/rotation + ARM64 `libasa_bridge_native.so` + in-place update over `v1.2.0`)** has not yet been executed on physical hardware for `v2.0.0-rc1`.
- **Action**: Complete the single-pass 5-minute acceptance checklist in Section 3 below before tagging final `v2.0.0` GA.

### KI-02 — ARM64-Only Native Modules Not Executed on `x86_64` CI Emulator
- **Status**: `BY DESIGN (ARCHITECTURE DIFFERENCE)`
- **Detail**: The GitHub Actions emulator runs `x86_64` Android 14 (API 34) with KVM. Pure-DEX/Java targets and modules (such as `Asa Forge Launcher` and AC-16 `org.karisyono.offlinenotes` + `mod-notes-accessibility`) execute natively on `x86_64` and were verified live in CI. Native ARM64 `arm64-v8a` `.so` modules (`libasa_bridge_native.so`, `libasa_vitality.so`) are verified on host `x86_64` under ASan+UBSan (`80,236 cmds/sec`) and cross-compiled to 16 KB-aligned `arm64-v8a` ELF via NDK 27.2, with on-device ARM64 execution deferred to the single physical Android 16 ARM64 acceptance pass (and previously verified on hardware in `v1.1.0`).

### KI-03 — OBB / External Expansion Files Inside `.xapk` Bundles
- **Status**: `DOCUMENTED LIMITATION`
- **Detail**: `BundleArchiveExtractor` extracts and validates base + split `.apk` files from `.apk`, `.apks`, and `.xapk` archives (with ZipSlip, ZipBomb, and duplicate-entry guards). If a `.xapk` archive contains Android `.obb` expansion blobs, Asa Forge safely ignores/skips them during APK patching and does not copy `.obb` files into `/sdcard/Android/obb/` (due to Android 11–16 Scoped Storage restrictions in non-root offline mode). Users must place `.obb` files manually if a target requires them.

### KI-04 — Non-Root Re-Signing Requires Reinstall on First Patch
- **Status**: `ANDROID PLATFORM CONSTRAINT (NON-ROOT)`
- **Detail**: Because Asa Forge operates 100% non-root without bypassing Android PackageManager signature verification, patching a target app for the first time signs the output with the user's device-local keystore (`asaforge_local_signer`). If the original app signed by a different key is installed, Android requires uninstalling the original once before installing the patched build (after Asa Forge captures the Clean Baseline). Subsequent re-patches and Same-Signer Rollback Vault restores update in-place preserving app data.

### KI-05 — Safe-Mode Guard Requires Two Consecutive Unclean Startup Crashes
- **Status**: `BY DESIGN`
- **Detail**: `SafeModeGuard` automatically quarantines a crashing runtime after 2 consecutive unclean startup failures (`< 3s` steady-state uptime) and clears the counter once the host reaches 3 seconds of healthy uptime or cleanly finishes. On the first crash, the runtime records strike 1 so a single transient OS kill does not falsely enter Safe Mode.

### KI-06 — Strictly Out-of-Scope / Hard-Blocked Categories
- **Status**: `PERMANENT PLATFORM POLICY`
- **Detail**: Asa Forge is a general-purpose modular Android patching platform for local gameplay, local items/inventory, UI customization, performance optimization, accessibility, and offline QoL. The following scopes are unconditionally blocked at both `.afmod` and `.aftarget` layers and are **never** supported:
  - `MONETIZATION_BILLING`
  - `PAID_CONTENT_BYPASS`
  - `AUTH_SERVER_MANIPULATION`
  - `MULTIPLAYER_CHEAT`
  - `DRM_INTEGRITY_BYPASS`

---

## 2. Minor Hygiene Note (CI Tooling)
- GitHub Actions logs emit a standard deprecation notice for `actions/checkout@v4` / `actions/setup-java@v4` (Node.js 20 -> Node.js 24 migration scheduled by GitHub). This does not affect builds or runtime and can be upgraded to `@v5` in `v2.0.1`.

---

## 3. Consolidated Final Physical Hardware Acceptance Test (1 Pass, ~5 Minutes)

All files are staged together in `/sdcard/Download/asa_forge_v2.0.0-rc1/`.

1. **In-Place Upgrade (`v1.2.0` -> `v2.0.0-rc1`)**:
   - Install `AsaForge-v2.0.0-rc1-official.apk` directly over existing `v1.2.0` (do **not** uninstall).
   - Verify version shows `v2.0.0`, existing Clean Baselines & modules remain intact, and no crash occurs.
2. **Batch B1 Offline `.apks` Baseline Import**:
   - Select `Sandbox Split` -> tap **`Impor Baseline Offline (.apk / .apks / .xapk)`** -> pick `sandbox-split-unpatched.apks` -> verify baseline locks cleanly without needing the app pre-installed.
3. **Batch B6 Signed `.aftarget` Pack Import & AC-16**:
   - In Target Registry card, tap **`Impor Target (.aftarget/.json)`** -> pick `offline-notes.aftarget` -> confirm Ed25519 signature verification prompt (`TRUSTED_BUILTIN`) -> verify `Offline Notes` registers cleanly.
4. **Batch B7 Modules Search/Filter & Preset Profiles**:
   - Open `Modul` tab -> test search input + target filter chips.
   - Return to `Aplikasi` tab -> save a module Preset Profile -> toggle a module -> re-apply Preset Profile.
5. **Batch B2 & B4 Overlay SDK v2 + ARM64 Lua/Native Runtime**:
   - Re-patch `Sandbox Lua` (`com.asaforge.sandbox.lua`) with `mod-lua-vitality` + `mod-lua-forge-kit` (and/or `Offline Notes` with `mod-notes-accessibility`).
   - Open the patched app -> drag floating `AF • N` pill -> verify magnetic edge snap -> toggle an overlay control -> check **`AF Info`** tab (diagnostics & Safe-Mode status) -> rotate to Landscape (Dual-Pane overlay) -> force-close & relaunch app to confirm pill position & toggle state persisted!
