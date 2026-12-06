# Asa Forge `v1.1.0` — Native Runtime Expansion Plan (`docs/ASA_FORGE_NATIVE_RUNTIME_PLAN.md`)

> **Base Repository**: `https://github.com/arisynn/asa-forge.git`  
> **Reference Commit**: `5096043` (`v1.0.0`, MPL-2.0 Core / Apache-2.0 SDK)  
> **Author / Maintainer**: Karisyono (`arisyn@outlook.co.id`)  
> **Target Environment**: Android 16 ARM64 (`compileSdk=36`, `targetSdk=36`, `minSdk=28`, non-root, 16 KB ELF alignment, offline-first)  
> **Mode**: **APPROVED WITH MINOR REVISIONS (v1.1 — Implementing in CI-Gated Checkpoints)**

---

## 0. Approved Review Revisions Incorporated (Revisions #1–#8)

1. **Android 16 `ClassLoader.getResourceAsStream` Verification Gate**: `AsaBridgeComponentFactory` reads `delegateFactory` from `assets/asaforge/runtime-config.json` via `ClassLoader.getResourceAsStream(...)` and records the exact `delegateResolutionSource` (`CONFIG_CLASSPATH_RESOURCE`, `FALLBACK_LEGACY`, or `DEFAULT_SUPER`). Legacy fallback is **retained** until real Android 16 ARM64 device logs verify `CONFIG_CLASSPATH_RESOURCE` succeeds cleanly.
2. **Single-Owner Lua 5.4 Runtime Linkage**: Only the host application (`libsandbox_lua.so`) links Lua 5.4.7 and accesses `lua_State*`. `libasa_bridge_native.so` is **100% Lua-header-free** — it manages the C++17 `FrameCommandQueue`, native module registry, capability enforcement, timeout/cancellation, and invokes a host-registered C executor vtable (`AsaLuaHostExecutor`) on the host's GL thread. This eliminates duplicate Lua linkage, ABI mismatch, and cross-DSO allocator double-free by construction.
3. **Lua Memory Budget, Restricted Libraries & Honest Guardrails**: The host's single Lua 5.4.7 VM uses a custom `lua_Alloc` memory cap (`4 MB` -> clean `LUA_ERRMEM`), exposes only a safe restricted library subset to module scripts (no `os`, `io`, `package`, `debug`, `dofile`, `loadfile`), and enforces an instruction-count budget hook (`LUA_MASKCOUNT`). These are explicitly documented as **operational resilience / anti-ANR guardrails**, NOT a complete security sandbox against hostile native code.
4. **Per-Module Negotiated API Version & Real v1.0.0 Artifact Testing**: `AsaBridgeContext.getAsaApiVersion()` returns each module's own `negotiatedApiVersion` (e.g., `1` for v1.0.0 modules, `2` for v1.1.0 modules). CI tests backward compatibility directly against the **original immutable v1.0.0 `.afmod` release binaries** from GitHub Release `v1.0.0`, not recompiled modules.
5. **Live Publisher Trust Re-Verification on Every Packaging**: `ModuleRegistryStore` and `PrePackagingValidator` re-verify every module's Ed25519 publisher fingerprint against live `PublisherTrustStore` before every packaging run. Revoked/unpinned publishers are immediately rejected regardless of cached registry metadata.
6. **Queue Timeout, Cancellation, Per-Module Capabilities & Separated Lifecycles**: `FrameCommandQueue` enforces per-command TTL timeout (`ASA_ERR_TIMEOUT`), individual/generation cancellation, explicit cleanup, and per-module capability bitmask checks (`ASA_ERR_CAPABILITY_DENIED`). Module initialization (`onModuleInit`, Application Context ready) is strictly separated from host-ready lifecycle (`onHostReady(AsaHostCapabilities)` / `onHostDetached()`).
7. **Test Keys for Dev/CI vs. Protected Official Release Signing**: Routine push/PR CI builds use ephemeral `keytool`-generated test signing keys. Official release signing keys (`ASAFORGE_KEYSTORE_*`) are restricted exclusively to protected release workflows (`refs/tags/v*` or explicit `workflow_dispatch` release input).
8. **Strict Separation of CI vs. Real Device Proof**: Desktop/CI verification never substitutes for live Android 16 ARM64 non-root hardware proof; device-dependent acceptance criteria remain `PENDING DEVICE TEST` until verified on hardware.

---

## 1. Repository Audit Summary (Commit `5096043`)

Direct line-by-line audit of commit `5096043` verified all 5 Phase 0 architectural hardening items plus licensing/build alignment:

| # | Audited File & Lines | Confirmed Finding at Commit `5096043` | Severity | Planned Fix (Phase 0) |
|---|---|---|---|---|
| **A1** | `asa-bridge-runtime/.../AsaBridgeComponentFactory.java:L25–52` | Uses hardcoded `KNOWN_SANDBOX_DELEGATES[]` array because `instantiateApplication()` executes before `Application.attachBaseContext()` (when `app.getAssets()` is unavailable). | **High** | Read `delegateFactory` explicitly from `assets/asaforge/runtime-config.json` via `ClassLoader.getResourceAsStream("assets/asaforge/runtime-config.json")` (works on Android ART `PathClassLoader` prior to `attachBaseContext()`), validate class name syntax, reject self-recursion (`AsaBridgeComponentFactory`), verify `AppComponentFactory` assignability, and retain clean fallback to `androidx.core.app.CoreComponentFactory` / `super` for backward compatibility. |
| **A2** | `asa-launcher/.../MainActivity.kt:L63–81` | Duplicates a hardcoded `AUTHORIZED_TARGETS` list separate from `TargetAuthorizationPolicy.BUILTIN_PROFILES` (`asa-guard/.../TargetAuthorizationPolicy.kt:L28–53`). | **Medium** | Promote `TargetAuthorizationPolicy` to the single source of truth by adding UI metadata fields (`shortName`, `kindLabel`, `targetCategory`, `showInLauncherSwitcher`, `supportsLuaHost`) to `TargetProfile`; `MainActivity` consumes `TargetAuthorizationPolicy.getLauncherTargetProfiles()` dynamically. |
| **A3** | `asa-module/.../AfmodFormat.kt:L281–285, L437` | Parses `maxAsaApiVersion` (`L437`) into `AfmodManifest`, but only validates `manifest.minAsaApiVersion > CURRENT_ASA_API_VERSION` (`L281`). Furthermore, v1.0.0 modules serialize `maxAsaApiVersion: 1`, so naive bumping would break v1 modules. | **High** | Implement proper range-based API version negotiation (`SUPPORTED_API_RANGE = 1..2`): reject `min < 1` or `max < min`, compute intersection `[max(modMin, MIN_SUPPORTED), min(modMax, MAX_SUPPORTED)]`, reject empty intersection, and record `negotiatedApiVersion = min(modMax, MAX_SUPPORTED)`. Preserves 100% compatibility with v1.0.0 modules (`min=1, max=1` -> `negotiatedApi = 1`) while enabling API v2 modules (`min=2`) and ensuring v1.0.0 runtimes reject API v2 modules. |
| **A4** | `asa-core/.../MultiModulePackager.kt:L37–60`, `AsaForgeCli.kt:L112–119`, `AsaModuleModels.kt:L24–36` | `AsaModulePayload` does not carry `compatibleVersionCodes`, `supportedAbis`, or `publisherTrustLevel`; `MultiModulePackager` does not validate `mod.targetPackage == baseManifest.packageName`, target `versionCode`, or ABI overlap; `AsaForgeCli` `patch-afmod` checks signature validity but does not enforce trusted-publisher policy by default. | **High** | Introduce unified `PrePackagingValidator` in `asa-core` invoked by **both** Launcher and CLI: enforces target authorization, `mod.targetPackage == targetPkg`, `targetVersionCode in compatibleVersionCodes` (when non-empty), ABI overlap (`arm64-v8a`), trusted publisher (`TRUSTED_BUILTIN`/`TRUSTED_USER_PINNED`, with explicit `--allow-unpinned-test-key` flag strictly for dev/CI test keys), negotiated API version, and payload integrity. |
| **A5** | `asa-core/.../MultiModulePackager.kt:L146–162` | `if (name in injectedLibPaths) continue` silently overwrites host `.so` libraries in `base.apk` and fails to detect collisions with host `.so` libraries inside **split APKs** (`split_config.arm64_v8a.apk`). | **Critical** | Collect all host native library paths across `cleanBaselineSplitSet.allApks` (base + all splits) via `baselineInspection.splits.flatMap { it.nativeLibs }.toSet()`. Throw `HostNativeLibraryCollisionException` immediately if any module `.so` collides with any host `.so` in base or any split APK. Remove silent `continue` overwrite. |

---

## 2. High-Level v1.1.0 Extended Architecture

`v1.1.0` extends the existing 4-pillar `v1.0.0` repository without breaking any existing module or API v1 contract:

```mermaid
flowchart TB
    subgraph Launcher["AsaLauncher (MPL-2.0 • 0 INTERNET • Zero Code Execution)"]
        UI["MainActivity (reads TargetAuthorizationPolicy dynamically)"]
        REG["ModuleRegistryStore (Afmod schema v1 & v2: DEX/NATIVE/CONFIG/LUA/ASSET)"]
        VAL["PrePackagingValidator (TargetAuth + Package + Version + ABI + Trust + Host .so Collision)"]
        PKG["MultiModulePackager (CleanBaselineVault -> Multi-Split 16KB Aligned -> apksig v2/v3)"]
        UI --> REG --> VAL --> PKG
    end

    subgraph TargetProcess["Authorized Sandbox Target Process (e.g., com.asaforge.sandbox.lua)"]
        ACF["AsaBridgeComponentFactory (reads delegateFactory from runtime-config.json)"]
        COORD["AsaRuntimeCoordinator (API v1 & v2, Context-Ready)"]
        OVL["AsaDeclarativeOverlay (Activity-Scoped, Zero SYSTEM_ALERT_WINDOW)"]
        NB["asa-bridge-native (MPL-2.0 Runtime + Apache-2.0 C ABI)"]
        Q["FrameCommandQueue (Bounded Ring Buffer, Mutex, Cancellation Gen)"]
        LUA["Host-Owned Lua 5.4.7 VM (GL Thread Only • xpcall + Stack Guard + Budget Hook)"]
        MOD1["Sample .afmod #1: mod-lua-forge-kit (Lua + Declarative Overlay)"]
        MOD2["Sample .afmod #2: mod-lua-vitality (Native C ABI .so + Lua + Overlay)"]

        ACF --> COORD
        COORD --> MOD1
        COORD --> MOD2
        MOD1 --> OVL
        MOD2 --> OVL
        MOD2 --> NB
        OVL -->|UI Thread Enqueue| Q
        NB -->|Native Enqueue| Q
        Q -->|GL Thread Drain| LUA
    end

    PKG -. "PackageInstaller.Session" .-> TargetProcess
```

### Licensing Alignment (Preserved 100%)

| Component / Path | License | Notes |
|---|---|---|
| `asa-guard/`, `asa-module/`, `asa-core/`, `asa-launcher/`, `asa-bridge-runtime/` | **MPL-2.0** | File-level copyleft (`LICENSE`) |
| `asa-bridge-sdk/` | **Apache-2.0** | Public Java/Kotlin SDK (`asa-bridge-sdk/LICENSE`) |
| `asa-bridge-native/include/` | **Apache-2.0** | Public stable C ABI headers (`asa-bridge-native/include/LICENSE`) |
| `asa-bridge-native/src/` | **MPL-2.0** | Runtime implementation of C ABI, `FrameCommandQueue`, & Lua adapter |
| `third_party/lua-5.4.7/` | **MIT** | Official unmodified Lua 5.4.7 C sources + verbatim MIT license notice |
| `targets/sandbox-lua/`, `sample-modules/` | **MPL-2.0** | Self-owned authorized sandbox & reference `.afmod` modules |
| Independent external `.afmod` modules | **Author's choice** | Open-source or proprietary |

---

## 3. Detailed Phase-by-Phase Design

### Phase 0 — Architecture Hardening (`asa-guard`, `asa-module`, `asa-core`, `asa-bridge-runtime`, `asa-launcher`)

1. **Explicit Validated Host Delegation (`AsaBridgeComponentFactory.java`)**:
   - Reads `delegateFactory` from `cl.getResourceAsStream("assets/asaforge/runtime-config.json")` via lightweight parser (no `Application` Context needed during `instantiateApplication()`).
   - Validation rules:
     - Rejects empty/whitespace, rejects `com.asaforge.bridge.runtime.AsaBridgeComponentFactory` (no self-loop), validates Java class name regex `^[a-zA-Z_$][a-zA-Z0-9_$.]*$`, verifies `AppComponentFactory.class.isAssignableFrom(cls)` before instantiation.
     - Backward-compatible fallback: if `delegateFactory` is blank (e.g., target had no original `appComponentFactory` in manifest), delegates cleanly to `super`. Logs explicit delegation decision (`EXPLICIT_CONFIG`, `DEFAULT_SUPER`, or `INVALID_REJECTED`).
2. **Single Source of Truth for Targets (`TargetAuthorizationPolicy.kt` + `MainActivity.kt`)**:
   - Extend `TargetProfile`:
     ```kotlin
     data class TargetProfile(
         val packageName: String,
         val displayName: String,
         val shortName: String,
         val kindLabel: String,
         val isMultiSplit: Boolean = false,
         val supportsLuaHost: Boolean = false,
         val showInLauncherSwitcher: Boolean = false,
         val mode: PolicyMode,
         val description: String
     )
     ```
   - Register `SANDBOX_LUA_PACKAGE = "com.asaforge.sandbox.lua"` (`AUTHORIZED_SANDBOX`, `supportsLuaHost = true`, `showInLauncherSwitcher = true`).
   - `MainActivity.kt` replaces local `AUTHORIZED_TARGETS` with `TargetAuthorizationPolicy.getLauncherAuthorizedProfiles()`.
3. **API Version Negotiation (`AfmodFormat.kt` + `AsaApiVersion.java`)**:
   - Define `MIN_SUPPORTED_ASA_API = 1`, `MAX_SUPPORTED_ASA_API = 2`.
   - Add `AfmodApiNegotiator.negotiate(minApi, maxApi, supportedMin, supportedMax) -> Int`:
     - Throws `AfmodFormatException` if `minApi < 1`, `maxApi != null && maxApi < minApi`, `minApi > supportedMax`, or `(maxApi ?: Int.MAX_VALUE) < supportedMin`.
     - Returns `min(maxApi ?: supportedMax, supportedMax)`.
   - Store `negotiatedApiVersion` on `ParsedAfmod` and `AsaModulePayload`.
4. **Unified `PrePackagingValidator` (`asa-core`)**:
   - Validates prior to packaging in both `MultiModulePackager.patchAndSignMultiModule()` and `AsaForgeCli`:
     - `TargetAuthorizationPolicy.assertPatchAuthorized(baseManifest.packageName)`
     - Every module's `targetPackage == baseManifest.packageName`
     - `compatibleVersionCodes.isEmpty() || baseManifest.versionCode in compatibleVersionCodes`
     - `"arm64-v8a" in mod.supportedAbis` (and intersection with host ABIs if host ships native libs)
     - Trusted publisher enforcement (`TRUSTED_BUILTIN` or `TRUSTED_USER_PINNED`) unless caller explicitly enables test-key bypass flag (CLI `--allow-unpinned-test-key` only, never in Launcher UI).
5. **Host Native Library Collision Rejection (`MultiModulePackager.kt`)**:
   - Scans `baselineInspection.splits.flatMap { it.nativeLibs }.toSet()` across `base.apk` + every split APK.
   - Throws `HostNativeLibraryCollisionException` if any module `lib/arm64-v8a/<lib>.so` collides with any host `.so`. Removes silent `if (name in injectedLibPaths) continue`.
6. **Phase 0 Regression Test Suite**:
   - `AsaGuardSecurityTest`: TargetProfile single-source checks + `sandbox-lua` authorized + `com.ctugames.km2` permanently read-only.
   - `AfmodFormatAndRegistryTest`: `maxAsaApiVersion` enforcement (rejects `max < min`, `min > 2`, `max < supportedMin`; accepts v1 `1..1` -> negotiated `1`, v2 `2..2` -> negotiated `2`).
   - `AsaCorePipelineTest`: rejects wrong `targetPackage`, incompatible `versionCode`, incompatible ABI, untrusted publisher, and **host `.so` collision on BOTH base APK and split APK**!
   - `AsaBridgeDelegateValidationTest`: unit-tests `AsaBridgeComponentFactory` config-driven delegate resolution, self-recursion block, and invalid class rejection.

---

### Phase 1 — Native Bridge SDK (`:asa-bridge-sdk`, `:asa-bridge-runtime`, `:asa-bridge-native`)

1. **New Gradle Module `:asa-bridge-native`** (NDK `27.2.12479018`, CMake `3.22.1`, ARM64 `-Wl,-z,max-page-size=16384`):
   - **Public C ABI (`asa-bridge-native/include/asaforge/asa_native_abi.h` — Apache-2.0)**:
     ```c
     #define ASA_NATIVE_ABI_VERSION 1u
     #define ASA_CAP_LOGGING       (1ULL << 0)
     #define ASA_CAP_CONFIG        (1ULL << 1)
     #define ASA_CAP_TICK          (1ULL << 2)
     #define ASA_CAP_LUA_54        (1ULL << 3)
     #define ASA_CAP_FRAME_QUEUE   (1ULL << 4)
     #define ASA_CAP_OVERLAY_UI    (1ULL << 5)
     #define ASA_CAP_ASSETS        (1ULL << 6)

     typedef struct AsaHostCapabilities {
         uint32_t struct_size;
         uint32_t abi_version;
         uint32_t asa_api_version;
         uint32_t lua_version_num;   // 504 if Lua 5.4 present, else 0
         uint64_t capability_flags;
     } AsaHostCapabilities;

     typedef struct AsaHostApi {
         uint32_t struct_size;
         uint32_t abi_version;
         int32_t (*get_capabilities)(const struct AsaHostApi* api, AsaHostCapabilities* out_caps);
         void    (*log_message)(const struct AsaHostApi* api, int32_t level, const char* module_id, const char* message);
         void    (*report_error)(const struct AsaHostApi* api, const char* module_id, int32_t err_code, const char* message);
         int32_t (*read_config_json)(const struct AsaHostApi* api, const char* module_id, char* out_buf, size_t cap, size_t* out_len);
         int32_t (*read_asset)(const struct AsaHostApi* api, const char* module_id, const char* rel_path, uint8_t* out_buf, size_t cap, size_t* out_len);
         int32_t (*enqueue_command)(const struct AsaHostApi* api, const char* module_id, const char* command, const char* payload_json, uint64_t* out_req_id);
         int32_t (*cancel_command)(const struct AsaHostApi* api, uint64_t req_id);
     } AsaHostApi;

     typedef struct AsaNativeModuleDescriptor {
         uint32_t struct_size;
         uint32_t abi_version;
         const char* module_id;
         int32_t (*on_init)(const AsaHostApi* host, const char* module_id, const char* config_json);
         int32_t (*on_tick)(double dt_seconds, uint64_t frame_index);
         void    (*on_command_result)(uint64_t req_id, int32_t status, const char* result_json);
         void    (*on_shutdown)(void);
     } AsaNativeModuleDescriptor;
     ```
   - **Java/Kotlin SDK Extensions (`:asa-bridge-sdk` — Apache-2.0)**:
     - `AsaApiVersion.V1 = 1`, `AsaApiVersion.V2 = 2`, `AsaApiVersion.CURRENT = 2`.
     - New `AsaCommandCallback` interface + `AsaHostCapability` constants.
     - Additive `default` methods on `AsaBridgeContext` (zero break to API v1 modules!):
       - `default long getHostCapabilities() { return 0L; }`
       - `default byte[] readModuleAsset(String relativePath) { return null; }`
       - `default String readModuleLuaScript(String relativePath) { return null; }`
       - `default long dispatchHostCommand(String command, String payloadJson, AsaCommandCallback callback) { return -1L; }`
       - `default boolean cancelHostCommand(long requestId) { return false; }`
       - `default boolean registerDeclarativeOverlay(String overlaySchemaJson) { return false; }`
       - `default boolean registerNativeModule(String libBaseName) { return false; }`
     - Additive `default void onModuleShutdown() {}` on `AsaModuleEntry`.
   - **Native Runtime (`libasa_bridge_native.so` — MPL-2.0)**:
     - Bundled into `asa-launcher` assets alongside `asa-bridge-runtime.dex` (`MultiModulePackager` injects `lib/arm64-v8a/libasa_bridge_native.so` when API v2 / native/Lua modules are active, with 16 KB ELF validation and collision checks!).
     - Uses `dlopen` / `dlsym` inside the **target sandbox process** (NEVER inside launcher!) to bind exported `asa_native_module_entry()` symbols from authorized module `.so` libraries and pump `on_init`, `on_tick`, `on_command_result`, and `on_shutdown`.

---

### Phase 2 — Lua 5.4 Host Adapter (`asa-bridge-native` + `third_party/lua-5.4.7`)

1. **Bounded Thread-Safe `FrameCommandQueue` (`frame_command_queue.hpp`)**:
   - Fixed capacity `128` entries, max command name `64 B`, max JSON payload `16 KB`.
   - Protected by `std::mutex`; enqueue returns `ASA_ERR_QUEUE_FULL` (`-10`) cleanly under saturation (zero unbounded heap growth).
   - **Session Generation & Cancellation**:
     - Each host lifecycle session increments `uint64_t session_generation`.
     - `cancel(request_id)` marks an individual queued item cancelled; `invalidate_generation()` atomically cancels all stale pending requests on `Activity` destroy or host reset.
     - Timestamps `enqueue_ns` (`CLOCK_MONOTONIC`) recorded per command so host reports real **UI-to-GL command latency (`µs`)**!
2. **Explicit Host-Owned Lua 5.4 Contract (`asa_lua_host_abi.h` + `lua_host_adapter.cpp`)**:
   - The host application creates, owns, and closes its `lua_State*` **strictly on the GL/simulation thread**.
   - Host registers capability-scoped handlers:
     - `asa_lua_host_attach(lua_State* L, uint64_t capabilities)`
     - `asa_lua_host_register_command(const char* cmd_name, uint64_t required_cap, const char* lua_global_handler_name)`
     - `asa_lua_host_load_module_script(lua_State* L, const char* module_id, const char* script_name, const char* source_utf8)`
     - `asa_lua_host_drain_frame(lua_State* L, double dt_seconds, uint32_t max_cmds)`
     - `asa_lua_host_detach()`
   - **Protected Calls, Stack Validation & Budget Guard**:
     - Every script load (`luaL_loadbufferx`) and command invocation runs through **`lua_pcall` with `debug.traceback` error handler**.
     - **Stack Validation**: captures `int top = lua_gettop(L)` before every call and verifies/restores `lua_settop(L, top)` afterward (logging a stack-imbalance error if delta != 0).
     - **Instruction Budget Hook**: attaches `lua_sethook(L, budget_hook, LUA_MASKCOUNT, 200000)` before module Lua execution so runaway infinite loops abort safely via `luaL_error` instead of triggering an Android ANR!
3. **Honest Native Crash Isolation Boundary**:
   - Explicitly documented in code, SDK docs, and UI telemetry:
     - **Isolated**: Managed JVM exceptions (`try/catch`), Lua syntax/runtime/budget errors (`lua_pcall`), queue saturation, invalid JSON, unauthorized commands.
     - **NOT Isolated**: Native C/C++ memory corruption, null dereference, ABI mismatch, or assertion aborts (`SIGSEGV`, `SIGABRT`, `SIGBUS`) **cannot** be caught by Java `try/catch` or `lua_pcall` and will terminate the target sandbox process.

---

### Phase 3 — `.afmod` Format Expansion (`AfmodFormat.kt`, `AsaModuleModels.kt`, `ModuleRegistryStore.kt`, `MultiModulePackager.kt`, `AsaForgeCli.kt`)

1. **Versioned Schema Support (`schemaVersion` `1` and `2`)**:
   - `ALLOWED_ZIP_PREFIXES` expanded to include `"lua/"` alongside `"manifest.json"`, `"META-INF/"`, `"dex/"`, `"lib/arm64-v8a/"`, `"assets/"`, `"config/"`.
   - Supported payload types:
     - `DEX` (`dex/*.dex`, DEX magic validated)
     - `NATIVE_LIB` (`lib/arm64-v8a/*.so`, ARM64 + 16 KB ELF validated)
     - `CONFIG` (`config/defaults.json`, `StrictJsonParser` validated)
     - `LUA` (`lua/**/*.lua`, UTF-8 text validated, size cap `<= 2 MB`, requires `schemaVersion >= 2` and `minAsaApiVersion >= 2`)
     - `ASSET` (`assets/**/*`, path-traversal checked, size cap `<= 8 MB`, requires `schemaVersion >= 2` and `minAsaApiVersion >= 2`)
   - Every single entry in the `.afmod` ZIP MUST be declared in `manifest.json` with exact `size` and `sha256`, and `manifest.json`'s exact canonical UTF-8 bytes are signed by **Ed25519**.
2. **Per-Module Namespacing in Patched APK (`MultiModulePackager.kt`)**:
   - `assets/asaforge/modules/<moduleId>/defaults.json`
   - `assets/asaforge/modules/<moduleId>/lua/<relPath>`
   - `assets/asaforge/modules/<moduleId>/assets/<relPath>`
   - `runtime-config.json` extended backward-compatibly (`"schemaVersion": 2`, `"asaApiVersion": 2`, `"bridgeNativeLib": "libasa_bridge_native.so"` when needed, plus per-module `"negotiatedApiVersion"`, `"luaScripts": [...]`, `"assets": [...]`).
3. **Backward & Forward Compatibility Rules**:
   - v1.0.0 `.afmod` (`schemaVersion=1, minAsaApiVersion=1, maxAsaApiVersion=1`) -> loads & runs cleanly on v1.1.0 with `negotiatedApiVersion = 1`.
   - v1.1.0 `.afmod` with `LUA`/`ASSET` payloads (`schemaVersion=2, minAsaApiVersion=2`) -> runs cleanly on v1.1.0 (`negotiatedApiVersion = 2`) and is **explicitly rejected** by v1.0.0 runtimes (`schemaVersion != 1` and `minAsaApiVersion > 1`).
4. **CLI Extension (`AsaForgeCli.kt`)**:
   - Add `build-afmod-v2` subcommand accepting optional `--lua <dir>`, `--assets <dir>`, `--min-api`, `--max-api`, `--compat-codes` alongside existing `build-afmod` (kept 100% backward-compatible!).
   - Enforce `PrePackagingValidator` in `patch-afmod` (default requiring trusted publisher; `--allow-unpinned-test-key` explicit flag for dev test keys).

---

### Phase 4 — Declarative Overlay SDK (`AsaDeclarativeOverlay` + Upgraded `ConfigOverlayModule`)

1. **Engine & Game-Agnostic Declarative Schema (`assets/overlay_schema.json`)**:
   ```json
   {
     "schemaVersion": 1,
     "title": "Forge Kit",
     "accentHex": "#8D38FC",
     "sections": [
       {
         "id": "spawner",
         "title": "Item Spawner",
         "collapsed": false,
         "controls": [
           { "type": "searchable_list", "id": "item_pick", "label": "Catalog", "command": "sim.spawn_item", "items": [...] },
           { "type": "slider", "id": "speed", "label": "Sim Speed", "min": 0.25, "max": 4.0, "step": 0.25, "default": 1.0, "command": "sim.set_speed" },
           { "type": "toggle", "id": "auto_regen", "label": "Vitality Regen", "default": false, "command": "sim.set_stat" },
           { "type": "number_input", "id": "qty", "label": "Quantity", "default": 5, "command": "sim.inventory_tx" },
           { "type": "text_input", "id": "note", "label": "Craft Recipe ID", "default": "aether_blade", "command": "sim.craft_item" },
           { "type": "button", "id": "craft_now", "label": "Craft Selected", "command": "sim.craft_item" }
         ]
       }
     ]
   }
   ```
2. **Implementation (`asa-bridge-runtime/.../overlay/AsaDeclarativeOverlayHost.java`)**:
   - **Activity-scoped** (`android.R.id.content` `FrameLayout`) — **ZERO `SYSTEM_ALERT_WINDOW` permission**.
   - **Multi-module tabbed drawer**: when multiple modules register declarative schemas, the single sleek Obsidian Black (`#06050D` / `#120F20`) + Electric Purple (`#8D38FC` / `#DDBCFC`) floating **AF** handle expands into a tabbed panel showing each module cleanly!
   - **Supported controls**: `toggle` (`Switch`), `button`, `slider` (`SeekBar` + live formatted value), `searchable_list` (instant filter `EditText` + scrollable rows), `number_input`, `text_input`, and `collapsible_section` (tap header to collapse/expand).
   - **Draggable & Minimize/Restore**: smooth touch drag with click-vs-drag slop detection (`8dp`), viewport bounds clamping, instant minimize to compact floating AF pill, and restore.
   - **Portrait & Landscape**: listens to layout/configuration bounds and recalculates panel max width/height + respects `WindowInsets` display cutouts.
   - **Strict Cleanup**: `onActivityDestroyed(Activity)` removes overlay views from decor content, detaches listeners, and cancels pending UI runnables (zero `Activity` leaks!).
3. **Reference Upgrade (`ConfigOverlayModule.java`)**:
   - Backward-compatible with v1.0.0 `defaults.json` (`badgeText`), and when running on API v2 with a declarative `overlay` schema in `defaults.json`, mounts the full declarative panel cleanly.

---

### Phase 5 — Native Lua Sandbox (`:targets:sandbox-lua`) & Two Independent `.afmod` Modules

1. **Authorized Self-Owned Target `:targets:sandbox-lua` (`com.asaforge.sandbox.lua`)**:
   - **Tech Stack**: Kotlin Activity + `GLSurfaceView` (GLES 2.0) + CMake `3.22.1` + NDK `27.2.12479018` + C++17 + embedded official **Lua 5.4.7** (`third_party/lua-5.4.7`, MIT) + `-Wl,-z,max-page-size=16384` (16 KB ELF aligned).
   - **Original Simulation (`assets/sim/world_sim.lua`, 100% original sci-fi forge simulation)**:
     - **Item Spawner**: 16 original forge items (`forge_shard`, `obsidian_ingot`, `aether_core`, `violet_crystal`, `ration_pack`, `purified_water`, etc.).
     - **Inventory Transactions**: 20-slot bag with explicit `begin_tx()` / `commit_tx()` / `rollback_tx()`, stack merge, and overflow protection.
     - **Player Statistics**: `health` (`0..100`), `stamina` (`0..100`), `hunger` (`0..100`), `thirst` (`0..100`) updating smoothly every simulation tick scaled by `sim_speed`.
     - **Crafting**: 5 original recipes (e.g., `obsidian_ingot + aether_core -> forge_blade`) with atomic ingredient check + transaction rollback on shortage.
     - **Simulation Speed**: `0.25x .. 4.0x` safely clamped, visually reflected in the real-time OpenGL ES 2.0 pulse/orbit canvas!
   - **On-Screen Live HUD & Benchmark Readout**:
     - Displays `LUA_SANDBOX_PATCHED_VERIFIED (N ACTIVE)`, live player stats, inventory summary, active recipes, FPS, frame time `p50 / p95 (ms)`, command queue latency `p50 / p95 (µs)`, Lua heap (`KB`), and native RSS (`MB`).
2. **Two Independent External `.afmod` Modules (API v2, targeting `com.asaforge.sandbox.lua`)**:
   - **`mod-lua-forge-kit-1.0.0.afmod`** (`com.asaforge.mod.lua_forge_kit`):
     - Bundles DEX entry + `lua/forge_kit.lua` + `assets/overlay_schema.json` (searchable Item Spawner, Inventory Transaction test, Crafting button/input, Simulation Speed slider).
   - **`mod-lua-vitality-1.0.0.afmod`** (`com.asaforge.mod.lua_vitality`):
     - Bundles DEX entry + native ARM64 C++ module `libasa_vitality.so` (16 KB ELF, implementing `asa_native_abi.h` `asa_native_module_entry`, ticking on GL thread!) + `lua/vitality_rules.lua` + `assets/overlay_schema.json` (Health/Stamina/Hunger/Thirst toggles & numeric controls).

---

### Phase 6 — CI Workflow, Benchmarks & Acceptance Criteria

Extend `.github/workflows/build-asa-forge.yml`:
1. **JVM Regression & Security Suite**: Runs all 15 v1.0.0 tests + all new Phase 0–3 regression tests (`>= 26` tests, 100% pass).
2. **Host C++17 Native Queue & Lua 5.4 Benchmark Harness**: Compiles `FrameCommandQueue` + `LuaHostAdapter` + `third_party/lua-5.4.7` natively on `ubuntu-latest` (`g++ -O2 -std=c++17`), runs unit tests (bounded overflow, cancellation generation, `xpcall` error containment, stack-balance assertion, infinite-loop watchdog) + executes **10,000-command throughput & latency benchmark**, outputting structured metrics to `benchmark_report.md`.
3. **Stage 1 (Before External `.afmod`)**: Builds officially signed `AsaForge-v1.1.0-official.apk` (`versionCode=110`, `versionName="1.1.0"`, signed by `CN=Asa Forge Official` secret), `:targets:sandbox-basic`, `:targets:sandbox-split` (`bundletool` 3-split), and `:targets:sandbox-lua` (verifies `libsandbox_lua.so` + `libasa_bridge_native.so` 16 KB ELF alignment). Captures `LAUNCHER_SHA256_BEFORE`.
4. **Stage 2 (After Launcher Finalization — Zero-Rebuild Proof)**:
   - Builds all 5 legacy API v1 `.afmod` packages + 2 new API v2 `.afmod` packages (`mod-lua-forge-kit-1.0.0.afmod`, `mod-lua-vitality-1.0.0.afmod`).
   - Asserts `LAUNCHER_SHA256_BEFORE == LAUNCHER_SHA256_AFTER`.
   - E2E patches `sandbox-basic` (API v1), `sandbox-split` (3-split API v1), and `sandbox-lua` (both API v2 Lua + Native `.afmod` modules simultaneously!).
   - Verifies **every patched APK** with `apksigner verify --min-sdk-version 28` and `zipalign -c -v -P 16 4`.
   - Security audit: **0 `INTERNET`** permissions on launcher, **0 `DexClassLoader`/`InMemoryDexClassLoader`/`System.load(`** in launcher, **`com.ctugames.km2` remains `READ_ONLY_INSPECT`**.
5. **Android 16 ARM64 Device Verification & Live Benchmark**:
   - User installs `AsaForge-v1.1.0-official.apk` in-place (official signer preserved!) + `sandbox-lua-unpatched.apk`, imports both Lua `.afmod` modules offline via SAF, patches & installs `sandbox-lua`, and verifies live overlay UI, item spawning, inventory transactions, stats, crafting, simulation speed, portrait/landscape, and live CPU/RAM/frame-time/command-latency readout (plus `dumpsys gfxinfo` & `dumpsys meminfo` via RISH!).

---

## 4. Acceptance Criteria Checklist

| ID | Criterion | Verification Method |
|---|---|---|
| **AC-01** | All 15 v1.0.0 regression tests remain green | Gradle CI (`:asa-guard:test`, `:asa-module:test`, `:asa-core:test`) |
| **AC-02** | All Phase 0–3 security & regression tests pass (delegate validation, API negotiation, target/version/ABI/trust validation, base & split host `.so` collision rejection, `LUA`/`ASSET` tampering rejection) | Gradle CI + C++ native test harness |
| **AC-03** | API v1 modules (`min=1, max=1`) continue working without rebuild; API v2 modules (`min=2`) rejected on v1 runtimes and accepted on v1.1.0 | Automated unit tests + CI E2E |
| **AC-04** | `:targets:sandbox-lua` runs natively on Android 16 ARM64 non-root (`GLSurfaceView` + Lua 5.4.7) | Real device verification + `logcat` |
| **AC-05** | Two independent `.afmod` modules (`mod-lua-forge-kit` + `mod-lua-vitality`) run simultaneously and communicate with host via C ABI + `FrameCommandQueue` + Declarative Overlay (zero `SYSTEM_ALERT_WINDOW`) | Real device verification + screenshots |
| **AC-06** | Building/updating `.afmod` archives does not change `AsaForge-v1.1.0-official.apk` SHA-256 | CI Stage 1 vs Stage 2 SHA-256 assertion |
| **AC-07** | Every APK & native `.so` passes Android 16 16 KB alignment | `zipalign -c -v -P 16 4` + `Elf16KbValidator` |
| **AC-08** | Multi-split (`sandbox-split`) installation & same-signer rollback remain 100% functional | CI 3-split E2E + `InstallHistoryAndRollbackTest` |
| **AC-09** | CPU, RAM (`dumpsys meminfo`), frame time (`p50`/`p95` via `dumpsys gfxinfo` + HUD), and command queue latency (`µs`) benchmarked and documented | CI benchmark harness + live Android 16 report |
| **AC-10** | Zero new `INTERNET` permissions; zero private keys committed; unauthorized targets (`com.ctugames.km2`) remain permanently `READ_ONLY_INSPECT` | CI `aapt2` + grep + policy test audit |

---

## 5. Implementation Order & Deliverables

1. **Phase 0**: Architecture Hardening + regression tests -> CI green checkpoint.
2. **Phase 1 & 2**: `:asa-bridge-native` (Apache-2.0 C ABI + MPL-2.0 runtime + `FrameCommandQueue` + Lua 5.4.7 host adapter) + C++ test/benchmark harness -> CI green checkpoint.
3. **Phase 3**: `.afmod` schema v2 (`LUA` + `ASSET` payloads + namespacing + CLI `build-afmod-v2`) -> CI green checkpoint.
4. **Phase 4**: `AsaDeclarativeOverlayHost` + upgraded `ConfigOverlayModule`.
5. **Phase 5 & 6**: `:targets:sandbox-lua` + `mod-lua-forge-kit` + `mod-lua-vitality` + `docs/ASA_FORGE_NATIVE_RUNTIME_SDK.md` + CI v1.1.0 build & benchmark report -> Real Android 16 ARM64 device E2E verification -> update `docs/ASA_FORGE_PROGRESS.md` & release `v1.1.0`.
