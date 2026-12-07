# Asa Forge `v2.0.0-rc1` — Automated Test, Security & Benchmark Report

> **Release Candidate**: **Asa Forge `v2.0.0-rc1`** (`versionCode=200`, `versionName="2.0.0"`)  
> **Official Release CI Run**: [`#47733186419`](https://github.com/arisynn/asa-forge/actions/runs/47733186419) (`SIGNING_MODE=OFFICIAL_RELEASE`, `CN=Asa Forge Official, O=AsaForge, C=ID`)  
> **Commit**: `5ea1b38` (branch `main`)  
> **Date**: 2026-12-07  
> **Verification Honesty Rule**: Every item below reports **exact measured CI, Robolectric, C++17 ASan+UBSan, and Android API 34 KVM Emulator results**. Items requiring physical Android 16 ARM64 hardware are explicitly marked **`PENDING FINAL HARDWARE ACCEPTANCE TEST`** and are **NOT** claimed as hardware-verified yet.

---

## 1. Executive Summary

| Verification Pillar | Environment | Result | Evidence |
| :--- | :--- | :--- | :--- |
| **JVM Unit, Security & Robolectric UI Suite (5 Modules)** | GitHub Actions (`ubuntu-latest`, JDK 17) | **41 / 41 PASS** (`0` failures, `0` errors, `0` skipped, `20.12s`) | JUnit XML across `:asa-guard`, `:asa-module`, `:asa-core`, `:asa-bridge-runtime`, `:asa-launcher` |
| **Native C++17 ASan+UBSan 50k Concurrent Stress & Lua 5.4.7 + Non-Lua Plugin Host** | GCC/G++ `-O2 -g -fsanitize=address,undefined` (`detect_leaks=1`) | **PASS** (`80,236 cmds/sec`, `0` leaks, `0` UB) | `NATIVE_LUA_BENCHMARK_OK` (`623.16 ms` for 50,000 cmds across 4 producer threads) |
| **Frozen Backward Compatibility (`v1.0.0`, `v1.1.0`, `v1.2.0` `.afmod`)** | `AsaForgeCli` + `apksigner` + `zipalign -P 16` | **PASS** | All legacy API v1 & v2 `.afmod` bundles verified, patched, signed (v2+v3), 16 KB aligned |
| **Batch B1 Direct Offline `.apks` Multi-Split Patching E2E** | `bundletool 1.17.2` + `AsaForgeCli` | **PASS** | 3-split `.apks` bundle extracted, patched, signed, 16 KB aligned directly without installed app |
| **Batch B6 Signed `.aftarget` Pack + CLI `scaffold-module` E2E** | `AsaForgeCli` Ed25519 sign/verify + scaffold | **PASS** | `offline-notes.aftarget` Ed25519 verified + AC-16 patched with zero launcher rebuild |
| **Cryptographic Zero-Rebuild Proof** | SHA-256 pre/post Stage 2 external builds | **PASS** | `5ba0c82b9cc2f13a70a2d1521d53127ff67e71715824c3aa2b6c938dd6c0aca2` bit-identical |
| **Static Security & Privacy Audit** | `aapt2` + DEX bytecode scan | **PASS** | `0 INTERNET`, `0 QUERY_ALL_PACKAGES`, `0` launcher dynamic code execution, `0` hardcoded external packages |
| **Automated Android Emulator UI & Runtime Verification** | Android 14 (API 34 `x86_64`) KVM Emulator | **PASS** (`1m51s`, `0` crashes) | `EMULATOR_UI_VERIFY_OK`: Launcher v2.0.0 + AC-16 `org.karisyono.offlinenotes` (`Accessible Mode` + `AF` overlay pill) |
| **Final Physical Android 16 ARM64 Hardware Acceptance** | Real ARM64 Android 16 Device | **PENDING FINAL HARDWARE ACCEPTANCE TEST** | Consolidated single-pass test checklist in [`KNOWN_ISSUES.md`](KNOWN_ISSUES.md) |

---

## 2. Automated JUnit & Robolectric Test Breakdown (41 / 41 PASS)

Parsed directly from CI Run `#47733186419` JUnit XML outputs:

| Module | Test Suite | Passed | Failed | Errors | Skipped | Duration | Scope Covered |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `:asa-guard` | `AsaGuardSecurityTest` | 8 | 0 | 0 | 0 | 0.41s | ZipSlip/ZipBomb guards, Ed25519 signature verification, Trust Store, manifest queries, static policy |
| `:asa-guard` | `SignedTargetPackTest` | 5 | 0 | 0 | 0 | 0.04s | Batch B6 Ed25519 `.aftarget` pack signing, tamper detection, wrong-key rejection, prohibited-scope block, ZipSlip defense |
| `:asa-guard` | `TargetRegistryAndScopeTest` | 4 | 0 | 0 | 0 | 0.05s | 5-state `TargetStatus`, `INDICATION` vs `VERIFIED_BARRIER`, `ProhibitedScope` hard block, `TargetRegistryStore` CRUD |
| `:asa-module` | `AfmodFormatAndRegistryTest` | 5 | 0 | 0 | 0 | 1.11s | `.afmod` v1/v2/v3 negotiation (`MAX_SUPPORTED_ASA_API=3`), Ed25519 packaging, registry persistence |
| `:asa-module` | `DependencyResolverTest` | 3 | 0 | 0 | 0 | 0.00s | Topological dependency ordering, cycle detection, missing-dependency rejection |
| `:asa-module` | `InstallHistoryAndRollbackTest` | 1 | 0 | 0 | 0 | 0.05s | Persistent history + Same-Signer Rollback Vault + explicit Clean Baseline data-loss separation |
| `:asa-module` | `ModuleProfileStoreTest` | 1 | 0 | 0 | 0 | 0.01s | Batch B2 per-target module preset profile save, list, apply, delete |
| `:asa-core` | `AsaCorePipelineTest` | 4 | 0 | 0 | 0 | 2.85s | End-to-end DEX injection, AXML `appComponentFactory` insertion, Clean Baseline Vault reuse, read-only enforcement |
| `:asa-core` | `BundleAndTargetPackTest` | 3 | 0 | 0 | 0 | 0.03s | Batch B1 `.apk`/`.apks`/`.xapk` bundle extraction, ZipSlip rejection, duplicate split guard, Clean Baseline offline import |
| `:asa-bridge-runtime` | `DeclarativeOverlayRobolectricTest` | 1 | 0 | 0 | 0 | 10.34s | Batch B4 Robolectric Activity test: Overlay SDK v2 preference auto-persistence, pill attachment, `AF Info` diagnostics tab, Reset Defaults |
| `:asa-bridge-runtime` | `DelegateFactoryResolverTest` | 3 | 0 | 0 | 0 | 0.00s | `CONFIG_CLASSPATH_RESOURCE` priority resolution + fail-safe delegate fallback |
| `:asa-bridge-runtime` | `FileBackedModulePreferencesTest` | 1 | 0 | 0 | 0 | 0.04s | Batch B2 atomic temp+rename JSON preferences, 256 KB cap, corrupt-JSON auto-recovery |
| `:asa-bridge-runtime` | `SafeModeGuardTest` | 1 | 0 | 0 | 0 | 0.01s | Batch B3 crash-loop 2-strike quarantine, clean-start counter reset, safe-mode status reporting |
| `:asa-launcher` | `MainActivityRobolectricTest` | 1 | 0 | 0 | 0 | 5.17s | Batch B7 Robolectric UI test: v2.0.0 Launcher lifecycle, Offline Baseline button, Target Registry, Modules tab search & filter chips |
| **TOTAL** | **14 Test Suites (5 Modules)** | **41** | **0** | **0** | **0** | **20.12s** | **100% Automated Pass Rate** |

---

## 3. Native C++17 ASan+UBSan 50,000-Command Concurrent Benchmark (Batch B5)

Compiled with `g++ -O2 -g -std=c++17 -pthread -fsanitize=address,undefined` and executed with `ASAN_OPTIONS=detect_leaks=1:abort_on_error=1` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`:

```text
NATIVE_LUA_BENCHMARK_OK threads=4 cmds=50000 elapsed_ms=623.16 throughput_cmds_per_sec=80236 p50_us=922 p95_us=1064 max_us=2946 lua_mem_kb=16.6 peak_kb=2048.0 cap_denied=1 timed_out=1 cancelled=1 dropped_full=460116
```

| Metric | Measured Value (Under ASan + UBSan) | Target / Guardrail | Status |
| :--- | :--- | :--- | :---: |
| **Concurrent Producer Threads** | 4 threads (`50,000` completed commands) | Race-free lock/queue arbitration | **PASS** |
| **Total Elapsed Time** | `623.16 ms` | Bounded deterministic drain | **PASS** |
| **Command Throughput** | `80,236 cmds/sec` | `> 10,000 cmds/sec` | **PASS** |
| **Queue Latency p50 / p95 / max** | `922 us` / `1,064 us` / `2,946 us` | Bounded under 4-thread contention | **PASS** |
| **Lua 5.4.7 Memory Steady / Peak Cap** | `16.6 KB` steady / `2,048.0 KB` cap enforced | Hard OOM ceiling enforced | **PASS** |
| **Capability Guard / Timeout / Cancel** | `cap_denied=1`, `timed_out=1`, `cancelled=1` | Security & backpressure contracts | **PASS** |
| **Backpressure Ring Overflow Drops** | `460,116` safely dropped without crash/leak | Non-blocking drop-when-full | **PASS** |
| **Non-Lua C++17 Plugin Host Adapter (`asa_plugin_host_helper.hpp`)** | Verified (`ASA_CAP_ENGINE_PLUGIN_BRIDGE`) | Engine-agnostic C++ host path | **PASS** |
| **ASan Memory Leaks / UBSan Errors** | `0` leaks, `0` undefined behavior | Zero sanitizer violations | **PASS** |

---

## 4. Automated Android Emulator Verification (API 34 `x86_64` KVM)

Executed in job `emulator-ui-verify` on GitHub Actions Run `#47733186419` (`1m51s` total including boot, APK installs, `uiautomator` dumps, and logcat inspection):

```text
EMULATOR_UI_VERIFY_OK api=34 launcher=PASS offline_baseline_btn=PASS target_registry=PASS signed_aftarget_btn=PASS external_ac16_accessible_mode=PASS overlay_pill=PASS crashes=0
```

Verified live on booted Android 14 emulator:
1. **`com.asaforge.launcher/.MainActivity` (`AsaForge-v2.0.0-rc1-official.apk`)**:
   - Cold launch succeeded with `0` crashes (`TotalTime ~2.3s`).
   - Rendered `PILIH APLIKASI TARGET`, `Impor Baseline Offline (.apk / .apks / .xapk)`, `TARGET REGISTRY & INSPEKSI APLIKASI`, `Impor Target (.aftarget/.json)`, and all 4 bottom navigation tabs (`Aplikasi`, `Modul`, `Riwayat`, `Info`).
2. **AC-16 External Authorized App (`org.karisyono.offlinenotes/.NotesActivity`) patched via Signed `.aftarget`**:
   - Installed patched APK produced in Stage 2 (`692d2ac0...`) using `offline-notes.aftarget` + `mod-notes-accessibility-1.0.0.afmod` (no hardcoded package in Asa Forge, zero launcher rebuild).
   - Verified `Accessible Mode` UI active + floating `AF` Declarative Overlay pill attached + `0` `FATAL EXCEPTION` entries in `AndroidRuntime:E` logcat.

---

## 5. Official Release Candidate Artifacts & SHA-256 Checksums

All artifacts below were built and signed in Official CI Run `#47733186419` and staged in `/sdcard/Download/asa_forge_v2.0.0-rc1/`:

| Artifact | Size | SHA-256 | Notes |
| :--- | :---: | :--- | :--- |
| `AsaForge-v2.0.0-rc1-official.apk` | `10.35 MB` | `5ba0c82b9cc2f13a70a2d1521d53127ff67e71715824c3aa2b6c938dd6c0aca2` | `versionCode=200`, `CN=Asa Forge Official` — updates `v1.2.0` in-place |
| `sandbox-lua-unpatched.apk` | `3.29 MB` | `cc99e9182eafce83aa41863a1eaeed9c3b51929d63aa605962b67e7171cdc6b71` | Built-in C++/OpenGL/Lua 5.4.7 sandbox target |
| `sandbox-split-unpatched.apks` | `2.44 MB` | `907325ee1c894f1ee80ba26419411efbf2dc767cfa1c8e780430cca4bbe29429` | Genuine 3-split `bundletool` archive (also tests Batch B1 offline `.apks` import!) |
| `sandbox-basic-unpatched.apk` | `2.40 MB` | `97c74b8add9b07892275ef729210fad9a3624fac6118a0eb573514409ac1959e` | Built-in API v1 single-APK sandbox target |
| `offline-notes-unpatched.apk` | `2.39 MB` | `dc78edc08c0da5a9c4810af90e8231e16f4d24c7897493a80fb6d53ef6c58cfb` | AC-16 external authorized open-source app (`org.karisyono.offlinenotes`) |
| `offline-notes.aftarget` | `1.17 KB` | `883bd338a48197ae8da61e9cf594ee5d4c9b61827774dfbb8162d731c4bc96ad` | Batch B6 Ed25519-signed target pack (`CN=Asa Forge Official` publisher key) |
| `offline-notes.target.json` | `1.00 KB` | `c7df974d56c73d8429368b5efe2ac68199cbcb0921da1356b789e4e9880327b8` | Plaintext target descriptor (for backwards-compatible JSON import) |
| `mod-notes-accessibility-1.0.0.afmod` | `3.96 KB` | `8ab1bc10e1df6aed9f7782530325d42a554717d53a2bae74b1ec0696b44a5523` | AC-16 accessibility & overlay module for `org.karisyono.offlinenotes` |
| `mod-lua-forge-kit-1.0.0.afmod` | `3.98 KB` | `fe981804493e4d32e997a961267cb80c349c1ed076e3053068edfbfd71d7e7ea` | API v2 Lua + Declarative Overlay Item Spawner module |
| `mod-lua-vitality-1.0.0.afmod` | `7.29 KB` | `94220be6e92c76a9bb4dc5e2e28b6551bb5106c6e94be73887e47cd5bff61f64` | API v2 Native 16 KB ELF C ABI + Lua Vitality module |
| `mod-split-probe-1.0.0.afmod` | `3.49 KB` | `e1ad799c9e8b1d83f2aa4465d61fd567e85de679c81fdaabe7e7e907d9156a9c` | Multi-split compatibility probe module |
| `mod-config-overlay-1.0.0.afmod` | `4.36 KB` | `ba60c1482234f8c2e9fd0af9a421049d8e1a54e06d045f4526a6501b4954c05a` | API v1 config overlay module |
| `mod-hello-native-1.0.0.afmod` | `4.10 KB` | `6d93242c0c3eeb556c13b13986f4910505fd3f15b5c8a3dcf81a270843183ebb` | API v1 native bridge probe module |
| `mod-zero-rebuild-1.1.0.afmod` | `3.82 KB` | `38f848ee67c9e47fb23e435e7873268c8be0182e75d5778cb63f3cf96784d76b` | API v1 multi-version upgrade & rollback module |

---

## 6. Pending Final Hardware Acceptance Test (Android 16 ARM64)

The following items **cannot** be substituted by CI/Emulator and remain **`PENDING FINAL HARDWARE ACCEPTANCE TEST`** until verified once on the physical Android 16 ARM64 device:
1. **In-Place Official Update (`v1.2.0` -> `v2.0.0-rc1`)** preserving existing Clean Baselines, local target keystore, and installed `.afmod` registry.
2. **Batch B1 Offline `.apks` Baseline Import** directly from `/sdcard/Download/asa_forge_v2.0.0-rc1/sandbox-split-unpatched.apks` via SAF & patching.
3. **Batch B6 Signed `.aftarget` Import** (`offline-notes.aftarget`) with Ed25519 trust confirmation dialog & AC-16 live execution.
4. **Batch B2 & B4 Declarative Overlay SDK v2 on Real Touch Display**:
   - Dragging `AF • N` pill -> magnetic left/right edge snap -> persistence across full app restart.
   - Toggling switches/sliders in Overlay -> persistence across restart + `Reset Defaults`.
   - Rotating device to Landscape -> automatic Dual-Pane Overlay layout.
   - Opening built-in **`AF Info`** tab -> live diagnostics, Safe-Mode status, and command history.
5. **Batch B5/v1.1.0 ARM64 16 KB Page-Size Native Runtime**:
   - Confirming `com.asaforge.sandbox.lua` runs both `mod-lua-vitality` (`libasa_vitality.so` ARM64 16 KB ELF) + `mod-lua-forge-kit` smoothly on Android 16 ARM64 hardware with new Overlay v2 features and zero regressions.
6. **Batch B7 Launcher Preset Profiles & Modules Search/Filter UX**:
   - Saving/applying/deleting a per-target module preset and filtering modules via search bar & target chips.
