# Changelog — Asa Forge

All notable changes to Asa Forge are documented in this file.

## [2.2.4] — 2026-12-07 (`versionCode = 222`)

### Security, Runtime Compatibility & Bug Fixes (Full Pipeline Audit)
- **Deterministic Fail-Closed `AppComponentFactory` (`AsaBridgeComponentFactory`, `DelegateFactoryResolver`)**:
  - Removed hardcoded `LEGACY_FALLBACK_DELEGATES` guessing and silent `catch (Throwable ignored)` swallowing.
  - Added API 29–36 `instantiateClassLoader(ClassLoader, ApplicationInfo)` override to capture `ApplicationInfo.sourceDir` early and delegate custom ClassLoader creation cleanly.
  - Replaced regex JSON parsing with `org.json.JSONObject` validation and deterministic two-step lookup (`CONFIG_CLASSPATH_RESOURCE` → `CONFIG_APK_ZIP`).
  - Enforced fail-closed errors (`IllegalStateException` + full stack trace logging) on malformed `runtime-config.json`, self/indirect recursion, or missing/invalid declared `delegateFactory`.
- **9-Stage Structured Startup Diagnostics (`RuntimeStartupDiagnostics`, `AsaRuntimeCoordinator`, `RuntimeDiagnosticsStore`)**:
  - Emits ordered startup telemetry: `BOOTSTRAP_START` → `CONFIG_VALIDATED` → `FACTORY_RESOLVED` → `APPLICATION_CREATED` → `CONTEXT_READY` → `NATIVE_BRIDGE_LOADED` → `MODULE_INITIALIZED` → `ACTIVITY_CREATED` → `STARTUP_COMPLETE`.
  - Records last completed stage, failure stage, exception type, message, and stack trace into logcat (`AsaBridge_Startup`) and `runtime-diagnostics.json` (always persisted even on fatal config errors).
  - Fixed `dispatchActivityDestroyed()` prematurely clearing Safe-Mode crash counters on early crash-destroy.
  - Made `AsaRuntimeCoordinator` main `Handler` lazy-safe and added explicit error capture in `AsaNativeBridge`.
- **Split APK Runtime Integrity Fix (`PayloadIntegrityVerifier`)**:
  - Fixed `PayloadIntegrityVerifier.verifyApplication(Application)` to open `ApplicationInfo.splitSourceDirs` in addition to `sourceDir`, resolving `INTEGRITY_MISMATCH` false positives on multi-split APKs with split-targeted payload hashes.
- **Native C++17 / JNI Hardening (`asa_bridge_core.cpp`)**:
  - Added null-pointer & OOM guards across all JNI entrypoints (`nativeBindCoordinator`, `nativeRegisterModuleCaps`, `nativeLoadModuleSo`, `nativeLoadLuaScript`, `nativeEnqueueCommand`) plus `ExceptionCheck()` hygiene in `nativeBindCoordinator`.
  - Fixed thread-safety race in `notify_java_*` by taking `NewLocalRef` under mutex.
  - Fixed resource & registry leak when a native module's `on_init()` returns non-zero (now unregisters and calls `dlclose`).
  - Fixed mutex deadlock when `asa_bridge_load_lua_module_script()` invokes a re-entrant `load_script` callback.
  - Rejected duplicate `(module_id, so_name)` native module loads.
- **AXML, Multidex, ELF `DT_NEEDED`, ZIP & Launcher Hardening**:
  - Normalized shorthand relative `android:appComponentFactory` (e.g. `.MyFactory`) against `packageName` in `AxmlManifestEditor` & `MultiModulePackager`, and fixed `TYPE_STRING` check before indexing `pool.strings`.
  - Added `Elf16KbValidator.extractDtNeeded()` in `asa-guard` and unbundled `libc++_shared.so` rejection in `PrePackagingValidator`.
  - Added contiguous `classes*.dex` multidex gap validation and duplicate DEX class definition detection in `PrePackagingValidator`.
  - Added duplicate ZIP entry protection in `AlignedApkZipWriter` and uniform signer certificate consistency + post-repack manifest verification in `MultiModulePackager`.
  - Fixed `MainActivity` to inject `libasa_bridge_native.so` only when Lua/Native C-ABI is actually required (avoiding unnecessary `.so` injection into pure-JVM apps).
- **CI, Tests & Audit Report**:
  - Added `AsaBridgeComponentFactoryRobolectricTest`, expanded C++ ASan/UBSan tests, ELF `DT_NEEDED` tests, and `AsaCorePipelineTest` regressions.
  - Added ELF 16 KB + `DT_NEEDED` audit, runtime DEX + native bridge artifact upload, and 9-stage startup logcat verification in `.github/workflows/build-asa-forge.yml`.
  - Published [docs/V2.2.4_RUNTIME_AUDIT_AND_ROOT_CAUSE_REPORT.md](docs/V2.2.4_RUNTIME_AUDIT_AND_ROOT_CAUSE_REPORT.md).

## [2.2.3] — 2026-12-07 (`versionCode = 221`)

### Added
- **`.afmod` Targeted APK Entry Operations (`addEntries` & `replaceEntries`)**:
  - Added `addEntries` (add new files to exact APK destination paths) and `replaceEntries` (replace existing APK entries) alongside `removeEntries`.
  - Supports targeting `base.apk` or any specific split APK (by filename such as `split_config.arm64_v8a.apk` or Android `splitName` such as `config.arm64_v8a`).
  - Supports custom destination paths anywhere in the APK (assets, resources, `resources.arsc`, JSON configs, additional `classes*.dex`, native `.so` libraries, and `AndroidManifest.xml`), no longer limited to `assets/asaforge/modules/<id>/`.
  - Automatic payload validation by file type: DEX magic check + 4B uncompressed alignment, ARM64 ELF 16 KB alignment (`Elf16KbValidator`) + 16 KB uncompressed alignment, binary AXML parsing + `packageName` verification + automatic `AsaBridgeComponentFactory` delegation for replaced `AndroidManifest.xml`, `resources.arsc` header validation, and strict UTF-8 JSON validation.
- **Security, Collision Detection & Atomic Rollback**:
  - Blocks stale APK signature metadata smuggling (`META-INF/MANIFEST.MF`, `*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `stamp-cert-sha256`) and protects Asa Forge managed metadata (`runtime-config.json`, `patch-manifest.json`, `diagnostics-config.json`).
  - Retains wildcard, path traversal (`..`, `.`, `//`, `\`, `:`), control-char, duplicate path, and 100-entry removal caps.
  - Added cross-module destination collision detection in `DependencyResolver` and `PrePackagingValidator`.
  - Atomic temporary staging with automatic rollback in `MultiModulePackager`: any validation, signing, or SHA-256 integrity failure leaves previous signed output completely intact.
  - `patch-manifest.json` upgraded to schema v2 recording `addedEntries`, `replacedEntries`, `removedEntries`, and SHA-256 hashes across both `base.apk` and split APKs (`ApkInspector.verifyPatchedPayloadHashes(SplitSet)`).
- **CLI Authoring (`AsaForgeCli`)**:
  - Added `--add-entry <[targetApk::]destPath=localFile>`, `--replace-entry <[targetApk::]destPath=localFile>`, `--remove-entry <[targetApk::]destPath>`, split-scoped `--remove-entries`, and `--entry-ops-json <file.json>` to `build-afmod-v2`.
  - Extended `verify-afmod` and `patch-afmod` output with added/replaced/removed entry summaries, target APKs, and `IntegrityHashOK`.
- **Launcher UI (`MainActivity`)**:
  - Added **Pre-Patch Plan & Verification** card and **Post-Patch Result & Error Diagnostics** card showing: Files Added, Files Replaced, Files Removed, Target APK, Destination Path, Patch Status, Signature Verification, Integrity Verification, and Error Diagnostics (including rollback confirmation).
  - Updated module cards, APK Inspector, and `.md`/`.txt` inspection exports with added/replaced/removed entry details.
- **Testing & CI**:
  - Added comprehensive unit, security, collision, multi-split integration, and rollback tests in `AfmodFormatAndRegistryTest` and `AsaCorePipelineTest`.
  - Added real sandbox APK E2E verification (`addEntries` + `replaceEntries` + `removeEntries` + `apksigner` + 16 KB `zipalign`) in `.github/workflows/build-asa-forge.yml`.

### Compatibility
- 100% backward compatible with frozen Schema v1 & v2 `.afmod` archives, AsaBridge SDK, floating menu, Lua 5.4, native C-ABI, and accessibility modules.

## [2.2.2] — 2026-12-07 (`versionCode = 220`)
- Relaxed `AfmodRemoveEntryPolicy` directory allowlist to allow exact relative APK paths while tightening path-segment & ISO control character validation.

## [2.2.1] — 2026-12-07 (`versionCode = 219`)
- Added `.afmod` `removeEntries` support with manifest audit and split APK streaming removal.

## [2.2.0] — 2026-12-07 (`versionCode = 218`)
- Added `patch-manifest.json`, SHA-256 payload integrity verification, offline module updater, detailed certificate inspection, bridge diagnostics, and Shattered Pixel Dungeon C++17 native core example.
