# Asa Forge `v1.1.0` — Regression, Security & Native Benchmark Report

> **Version**: `v1.1.0` (`versionCode = 110`) — Native Runtime Expansion  
> **Repository**: `https://github.com/arisynn/asa-forge`  
> **Official Signed CI Run**: `#47681217611` (`SIGNING_MODE=OFFICIAL_RELEASE`, `CN=Asa Forge Official`)  
> **Dev CI Run (Ephemeral Test Key)**: `#47680813450` (`SIGNING_MODE=EPHEMERAL_TEST_KEY`)  
> **Phase 0 Checkpoint CI Run**: `#47679599556` (`SIGNING_MODE=EPHEMERAL_TEST_KEY`)

---

## 1. Automated CI Test Matrix (23/23 JUnit Tests PASS)

All 15 regression tests from `v1.0.0` remain green alongside 8 new Phase 0–3 security, compatibility, and format regression tests:

| Test Suite | Tests | Result | Scope |
| --- | :---: | :---: | --- |
| `DelegateFactoryResolverTest` (`:asa-bridge-runtime`) | 3 | **PASS** | Explicit config classpath delegation, tampered class rejection, temporary legacy fallback telemetry |
| `AsaCorePipelineTest` (`:asa-core`) | 4 | **PASS** | Single & multi-split APK patching, base+split host `.so` collision rejection (`PrePackagingValidator`) |
| `AsaGuardSecurityTest` (`:asa-guard`) | 7 | **PASS** | `TargetAuthorizationPolicy` single source of truth, `com.ctugames.km2` fail-closed `READ_ONLY_INSPECT`, Ed25519 trust checks |
| `AfmodFormatAndRegistryTest` (`:asa-module`) | 5 | **PASS** | Schema v1 & v2 (`LUA` + `ASSET` payloads), `AfmodApiNegotiator` (`1..2`), v1 rejection of v2, live trust re-verification after publisher revocation |
| `DependencyResolverTest` (`:asa-module`) | 3 | **PASS** | Module dependency & conflict resolution |
| `InstallHistoryAndRollbackTest` (`:asa-module`) | 1 | **PASS** | Persistent history + same-signer rollback vault |
| **Total** | **23** | **100% PASS** | Zero regressions across `v1.0.0` -> `v1.1.0` |

---

## 2. End-to-End Packaging, Compatibility & Security Checks (CI PASS)

| Check | Status | Evidence |
| --- | :---: | --- |
| **Real Frozen `v1.0.0` `.afmod` Backward Compatibility (Revision #4)** | **PASS** | Downloaded genuine frozen `.afmod` bundles from GitHub Release `v1.0.0` (`mod-hello-native`, `mod-config-overlay`, `mod-zero-rebuild`), verified Ed25519, negotiated API v1, patched `sandbox-basic`, passed `apksigner verify --min-sdk-version 28` & `zipalign -c -v -P 16 4` |
| **True Multi-Split (`bundletool 1.17.2`, 3-APK) E2E** | **PASS** | Patched `com.asaforge.sandbox.split` (`base` + `arm64_v8a` + `id`), verified all 3 splits with `apksigner` v2+v3 & 16 KB `zipalign` |
| **Native Lua 5.4 Sandbox (`com.asaforge.sandbox.lua`) 2-Module E2E** | **PASS** | Bundled `libasa_bridge_native.so` + `mod-lua-forge-kit` (API v2 `LUA` + `ASSET`) + `mod-lua-vitality` (API v2 `DEX` + `LUA` + 16 KB ARM64 C ABI `libasa_vitality.so`), passed `apksigner` & 16 KB `zipalign` |
| **Cryptographic Zero-Rebuild Proof** | **PASS** | `asa-launcher-release.apk` SHA-256 `58f826abd4e750456bdadbd331b112ac81e47a5f768195ca466cfaa464c8b800` bit-identical before & after building all 6 `.afmod` packages |
| **Signing Key Separation (Revision #7)** | **PASS** | Push/PR runs use `EPHEMERAL_TEST_KEY`; official keys activate only on `refs/tags/v*` or `workflow_dispatch -f sign_official_release=true` |
| **Launcher Security Audit** | **PASS** | `0` `INTERNET` permission (`aapt2 dump permissions`), `0` `DexClassLoader`/`InMemoryDexClassLoader`/`System.load(` in launcher/core/module/guard, `com.ctugames.km2` permanently `READ_ONLY_INSPECT` |

---

## 3. Host C++17 `FrameCommandQueue` & Single-Owner Lua 5.4.7 Benchmark (CI Runner)

Compiled with `g++ -std=c++17 -O2` linking `asa-bridge-native` (Lua-header-free) against host-owned `third_party/lua-5.4.7` (`asa_lua_host_helper.hpp`):

### Dev CI Run `#47680813450`
```text
NATIVE_LUA_BENCHMARK_OK cmds=10000 elapsed_ms=9.68 throughput_cmds_per_sec=1032756 p50_us=124 p95_us=144 max_us=245 lua_mem_kb=22.7 peak_kb=2048.0 cap_denied=1 timed_out=1 cancelled=1 dropped_full=5635
```

### Official Release CI Run `#47681217611`
```text
NATIVE_LUA_BENCHMARK_OK cmds=10000 elapsed_ms=11.68 throughput_cmds_per_sec=855942 p50_us=147 p95_us=165 max_us=331 lua_mem_kb=22.7 peak_kb=2048.0 cap_denied=1 timed_out=1 cancelled=1 dropped_full=8143
```

### Verified Safety Controls in Native Harness
- **Single-Owner Lua 5.4.7 Linkage**: `libasa_bridge_native.so` links ZERO Lua symbols; `lua_State` is created, allocated, and destroyed exclusively by the host binary.
- **Bounded Queue (`capacity = 128`)**: Verified clean `DROPPED_FULL` backpressure (`dropped_full > 0`) under producer burst without unbounded memory growth.
- **TTL Timeout & Cancellation**: Verified expired commands (`timed_out=1`) and explicitly cancelled handles (`cancelled=1`) never execute in the Lua VM.
- **Per-Module Capability Gating**: Verified unauthorized command dispatch returns `CAPABILITY_DENIED` (`cap_denied=1`).
- **Memory Budget (`lua_Alloc` cap)**: Verified Lua memory allocation stays bounded (`lua_mem_kb=22.7`, hard-capped at configured budget, peak `2048.0 KB` during allocation stress check).
- **Restricted Stdlib & Instruction Hook**: Blocked `os`, `io`, `package`, `debug`, `dofile`, `loadfile`, and `load`; verified `LUA_MASKCOUNT` aborts infinite loops without wedging the host frame loop.
- **Honest Isolation Boundary**: Native `SIGSEGV` / `SIGABRT` inside an untrusted `.so` module CANNOT be recovered by Java `try/catch` or Lua `lua_pcall`; native modules remain in-process and require Ed25519 publisher trust verification.

---

## 4. Official `v1.1.0` Artifact Checksums (CI `#47681217611`)

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `AsaForge-v1.1.0-official.apk` | 9.8 MB | `58f826abd4e750456bdadbd331b112ac81e47a5f768195ca466cfaa464c8b800` |
| `sandbox-lua-unpatched.apk` | 3.2 MB | `3cb8be023716f65001a95be9333f6a136e1191846438fd80e2522f5e357ab632` |
| `mod-lua-forge-kit-1.0.0.afmod` | 3.9 KB | `8947f92cb9b757eeb12d382b4286af97f7dbd4ef9de79168ba7cdd6e4e61003d` |
| `mod-lua-vitality-1.0.0.afmod` | 7.1 KB | `34ad71322bed4357ab323f0d1b3676f355ae5f303b73aabbe289cdc1645b415d` |
| `sandbox-basic-unpatched.apk` | 2.3 MB | `0d2dee07be276e71e916fd8db3e9a2fa7ffa8c1e232bb5430e3e9a7204ae1e27` |
| `sandbox-split-unpatched.apks` | 2.4 MB | `1448d0bcc1ce3c473e5f4e6523eaea977bace655b30909aac7e05ebaf9612a3b` |
| `mod-config-overlay-1.0.0.afmod` | 4.3 KB | `ba60c1482234f8c2e9fd0af9a421049d8e1a54e06d045f4526a6501b4954c05a` |
| `mod-split-probe-1.0.0.afmod` | 3.5 KB | `e1ad799c9e8b1d83f2aa4465d61fd567e85de679c81fdaabe7e7e907d9156a9c` |

---

## 5. Real Android 16 ARM64 Hardware Verification Gate (Revision #8)

> **IMPORTANT**: Desktop/Linux CI tests do **NOT** substitute for real Android 16 ARM64 hardware verification. The following exit gates remain **`PENDING REAL ANDROID 16 DEVICE VERIFICATION`** until executed and logged on physical hardware:

| Hardware Verification Gate | Status | Target Evidence |
| --- | :---: | --- |
| **In-Place Official Update (`v1.0.0` -> `v1.1.0`)** | `PENDING` | Install `AsaForge-v1.1.0-official.apk` over `v1.0.0` without uninstall; verify vault & keystore intact |
| **`DelegateSource` Resolution Check (Revision #1)** | `PENDING` | Confirm `DelegateSource: CONFIG_CLASSPATH_RESOURCE` on Android 16 before removing temporary legacy fallback |
| **`com.asaforge.sandbox.lua` Dual-Module Patch & Boot** | `PENDING` | Confirm `LUA_SANDBOX_PATCHED_VERIFIED (2 ACTIVE)`, `NativeBridgeAttached: true`, `HostReady: true`, live GLES 2.0 render |
| **Declarative Overlay SDK Live Interaction** | `PENDING` | Test draggable `AF • 2` pill, collapsible sections, Item Spawner, Inventory TX, Crafting, Vitality Auto-Regen (`libasa_vitality.so`), Sim Speed slider, minimize/restore, portrait/landscape, clean Activity destroy |
| **Android 16 Frame Timing & Memory Telemetry** | `PENDING` | Capture `dumpsys gfxinfo com.asaforge.sandbox.lua` and `dumpsys meminfo com.asaforge.sandbox.lua` on physical device |
| **`v1.0.0` Regression Sanity (`sandbox-basic` & `sandbox-split`)** | `PENDING` | Confirm existing `v1.0.0` targets remain operational after `v1.1.0` launcher upgrade |
