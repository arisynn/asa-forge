# Asa Forge Native Runtime & Module SDK (`v1.1.0`)

> **Copyright (c) 2026 Karisyono (`arisyn@outlook.co.id`)**  
> **SDK License**: **Apache-2.0** (`asa-bridge-sdk/`, `asa-bridge-native/include/`)  
> **Runtime License**: **MPL-2.0** (`asa-bridge-runtime/`, `asa-bridge-native/src/`)  
> **Target Platform**: Android 16 ARM64 (`API 28–36`, 16 KB ELF page alignment, offline-first)

---

## 1. API Versioning & Backward Compatibility

| Asa API Version | Supported By | Capabilities |
|---|---|---|
| **API v1** | Asa Forge `v1.0.0` & `v1.1.0` | `AsaModuleEntry` (`onModuleInit`, `onActivityCreated`, `onActivityDestroyed`), `AsaBridgeContext` v1 (`readDefaultConfigJson`, `loadNativeLibrary`, logging), `.afmod` schema v1 (`DEX`, `NATIVE_LIB`, `CONFIG`). |
| **API v2** | Asa Forge `v1.1.0+` (explicitly rejected on `v1.0.0`) | All API v1 features + `onHostReady` / `onHostDetached`, Native C ABI v1 (`asa_native_abi.h`), bounded `FrameCommandQueue`, single-owner Lua 5.4 host integration, Declarative Overlay SDK, `.afmod` schema v2 (`LUA` + `ASSET` payloads + `requestedCapabilities`). |

- **`AsaBridgeContext.getAsaApiVersion()`** returns each module's **per-module negotiated API version** (e.g., `1` for frozen `v1.0.0` modules, `2` for `v1.1.0` modules).
- All API v2 methods on `AsaBridgeContext` and `AsaModuleEntry` are Java `default` methods so existing API v1 `.afmod` binaries run with zero recompilation.

---

## 2. Java / Kotlin Module SDK (`asa-bridge-sdk` — Apache-2.0)

### Separated Lifecycle Guarantees
1. **`onModuleInit(AsaBridgeContext)`**: Invoked once strictly *after* `Application.attachBaseContext()` completes (`getAssets()` and `getFilesDir()` are guaranteed non-null) and before the first `Activity.onCreate()`.
2. **`onHostReady(AsaHostInfo, AsaBridgeContext)`**: Invoked *separately* only when an authorized native/Lua host attaches via `asa_bridge_host_attach()` and advertises its `capabilityFlags`.
3. **`onHostDetached()`**: Invoked when the host detaches or resets its simulation session (all queued commands for the previous generation are automatically cancelled with `ASA_ERR_CANCELLED`).
4. **`onActivityCreated` / `onActivityDestroyed`**: Forwarded cleanly via `Application.ActivityLifecycleCallbacks`.

---

## 3. Stable Native C ABI (`asa_native_abi.h` — Apache-2.0)

Native `.afmod` libraries (compiled for `arm64-v8a` with `-Wl,-z,max-page-size=16384`) export a single C entry point:

```c
#include "asaforge/asa_native_abi.h"

extern "C" ASA_EXPORT const AsaNativeModuleDescriptor* asa_native_module_entry(void) {
    return &my_descriptor;
}
```

### Key Structs & Error Codes
- `AsaHostCapabilities`: versioned, `struct_size`-tagged struct reporting `asa_api_version`, `lua_version_num` (`504`), `capability_flags`, and `session_generation`.
- `AsaHostApi`: host callback vtable (`get_capabilities`, `log_message`, `report_error`, `read_config_json`, `enqueue_command`, `cancel_command`).
- Status codes: `ASA_OK (0)`, `ASA_ERR_QUEUE_FULL (-10)`, `ASA_ERR_TIMEOUT (-11)`, `ASA_ERR_CANCELLED (-12)`, `ASA_ERR_CAPABILITY_DENIED (-13)`, `ASA_ERR_LUA_RUNTIME (-14)`, `ASA_ERR_LUA_BUDGET (-15)`, `ASA_ERR_LUA_MEMORY (-16)`.

---

## 4. Single-Owner Lua 5.4 Host Contract (`asa_lua_host_helper.hpp` — Apache-2.0)

To prevent duplicate Lua linkage, ABI mismatch, and cross-DSO allocator double-free:
- **ONLY the authorized host application** (e.g., `libsandbox_lua.so`) links Lua 5.4.7 and accesses `lua_State*` strictly on its GL/simulation thread.
- `libasa_bridge_native.so` is **100% Lua-header-free** and owns only the bounded C++17 `FrameCommandQueue` (`MAX_CAPACITY = 128`, `16 KB` max payload, per-command TTL timeout, cancellation, per-module capability enforcement) and native module registry.
- On each frame, the host calls `asa_bridge_drain_frame(dt, max_cmds)` on its GL thread; `libasa_bridge_native.so` dispatches validated commands back into the host's `AsaLuaHostExecutor` callbacks.

### Built-In Host VM Guardrails (`HostOwnedLuaVm`)
- **Memory Budget**: Custom `lua_Alloc` hard cap (`4 MB` default -> returns `NULL` -> clean `ASA_ERR_LUA_MEMORY`).
- **Restricted Libraries**: Exposes only `base` (without `dofile`, `loadfile`, `load`, `collectgarbage`), `table`, `string`, `math`, `utf8`. **Blocks `os`, `io`, `package`, `debug`.**
- **Protected Calls & Budget Hook**: Rejects precompiled Lua bytecode (`"t"` mode only), wraps calls in `lua_pcall` with strict `lua_gettop` stack restoration and `LUA_MASKCOUNT` instruction budget (`ASA_ERR_LUA_BUDGET`).

### Honest Native Isolation Boundary
> [!WARNING]
> - Managed JVM exceptions (`try/catch`) and Lua runtime/budget/OOM errors (`lua_pcall`) are safely isolated per module/command.
> - **Native POSIX signals (`SIGSEGV`, `SIGABRT`, `SIGBUS`) in C/C++ code CANNOT be recovered by Java `try/catch` or `lua_pcall` and will terminate the target sandbox process.**
> - Lua instruction hooks and restricted standard libraries are **operational resilience guardrails** (preventing accidental ANRs/bugs), **not** a complete security sandbox against malicious native code.

---

## 5. `.afmod` v2 Format (`LUA` & `ASSET` Payloads)

- `schemaVersion: 2`, `minAsaApiVersion: 2`, `maxAsaApiVersion: 2`.
- Adds `requestedCapabilities: [...]` and payload types:
  - `"LUA"` under `lua/<rel>.lua` (UTF-8 source only, `<= 2 MB`, SHA-256 + Ed25519 signed).
  - `"ASSET"` under `assets/<rel>` (`<= 8 MB`, SHA-256 + Ed25519 signed).
- Packager namespaces every module cleanly inside the patched APK:
  - `assets/asaforge/modules/<moduleId>/defaults.json`
  - `assets/asaforge/modules/<moduleId>/lua/<rel>`
  - `assets/asaforge/modules/<moduleId>/assets/<rel>`
- Host native library collisions across both base APK and all split APKs are rejected with `HostNativeLibraryCollisionException`.

---

## 6. Declarative Overlay SDK (`AsaDeclarativeOverlayHost`)

Modules register a pure JSON UI schema via `context.registerDeclarativeOverlay(schemaJson)`:
- **Activity-scoped** (`android.R.id.content`) — requires **ZERO `SYSTEM_ALERT_WINDOW` permission**.
- **Supported controls**: `toggle`, `button`, `slider`, `searchable_list`, `number_input`, `text_input`, inside `collapsible_section` cards.
- **UX**: Draggable Obsidian + Electric Purple floating **AF** pill, minimize/restore, multi-module tabs, responsive portrait & landscape bounds, and automatic view detachment on `Activity.onDestroy()`.
