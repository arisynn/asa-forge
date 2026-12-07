<p align="center">
  <img src="assets/branding/asa_forge_readme_banner.svg" alt="Asa Forge — Beyond the original." width="100%" />
</p>

# Asa Forge (`v2.2.4`)

> **Beyond the original.**  
> Modular Android 16 ARM64 (`.afmod` / `.aftarget`) application platform — non-root, local-first, zero launcher rebuild.

---

## What's New in v2.2.4

- **Full Runtime Compatibility, Bootstrap & Native Bridge Hardening**: Deterministic fail-closed `AppComponentFactory` (`instantiateClassLoader` API 29–36 + `CONFIG_APK_ZIP` fallback, zero silent guessing), 9-stage startup diagnostics (`BOOTSTRAP_START` → `STARTUP_COMPLETE`), multi-split `PayloadIntegrityVerifier`, JNI null-safety & deadlock fixes, shorthand relative factory normalization, contiguous multidex & duplicate DEX class validation, and ELF `DT_NEEDED` audits. See [V2.2.4 Runtime Audit & Root Cause Report](docs/V2.2.4_RUNTIME_AUDIT_AND_ROOT_CAUSE_REPORT.md) and [CHANGELOG.md](CHANGELOG.md).

## What's New in v2.2.3

- **Targeted `.afmod` APK Entry Mutations (`addEntries`, `replaceEntries`, `removeEntries`)**: Add new files, replace existing files, or remove files at exact relative destination paths inside `base.apk` or any specific split APK (not restricted to internal module asset directories). Supports extra DEX (`classes*.dex`), 16 KB aligned ARM64 native libraries (`.so`), assets, resources (`res/`, `resources.arsc`), JSON configs, and `AndroidManifest.xml` (with automatic `AsaBridgeComponentFactory` chaining).
- **Cryptographic Signing, Integrity & Collision Safety**: Preserves Ed25519 manifest signing, SHA-256 verification across base & split APKs (`patch-manifest.json` schema v2), ELF 16 KB & DEX 4B alignment, blocks stale `META-INF` signature smuggling, enforces cross-module destination collision checks, and performs atomic staging with automatic rollback on any patch failure.
- **Enhanced Launcher Pre-Patch & Post-Patch Diagnostics UI**: Displays Files Added, Files Replaced, Files Removed, Target APK, Destination Path, Patch Status, Signature Verification, Integrity Verification, and Error Diagnostics both before and after patching.
- **Full CLI Authoring**: `build-afmod-v2` now supports `--add-entry`, `--replace-entry`, `--remove-entries` / `--remove-entry`, and `--entry-ops-json`.
- **100% Backward Compatible**: Existing Schema v1 & v2 `.afmod` archives, AsaBridge SDK, floating menu, Lua 5.4, native C-ABI, and accessibility modules continue working unchanged. See [CHANGELOG.md](CHANGELOG.md).

## Core Platform Capabilities (v2.x)

- **Production Application Library**: Discovers installed apps and games with authentic app icons, live search, filter/sort, and direct import of uninstalled `.apk`, `.apks`, `.xapk`, and multi-split APK bundles.
- **Built-In Generic APK Inspector & Modding Potential Analysis (`.md` / `.txt` Export)**: Read-only analysis of Manifest, Engine/Stack, Split APK integrity, APK v1/v2/v3 signatures, native `.so` 16 KB ELF alignment, DEX readability (obfuscation check), app-owned classes (`Fields` & `Methods`), static modding candidates across 9 local gameplay/UX categories (strictly separated from billing, auth, monetization, and integrity systems), and `assets/` config/script breakdown — exportable to Markdown or Plain Text.
- **Dynamic Target Registry (`.aftarget` / `.target.json`)**: Zero hardcoded third-party apps or games in core source code. Add new authorized targets dynamically with zero launcher rebuild.
- **Dynamic AFMOD Matching & Verification**: Automatic module matching (`Active`, `Compatible`, `Update Available`, `Incompatible`, `Blocked`) with Ed25519 signature verification and API v1–v3 backward compatibility.
- **AsaGuard 4-Axis Evaluator**: Clearly separates Policy, Authorization, Technical Compatibility, and non-blocking Static Indications.
- **Safe Mode Recovery**: Crash-loop detection with per-module quarantine and interactive recovery (`Re-enable` / `Re-enable All`) while preserving app data and preferences.
- **Automatic Day/Night Theme**: Follows Android system Light and Dark mode seamlessly across launcher UI, branding, splash animation, loading overlays, and system dialogs.
- **Developer Mode**: Built-in test sandboxes, raw console logs, and diagnostics export stay hidden by default under `Settings -> Developer Mode`.

---

## Authoring `.aftarget` & `.afmod` (Humans & AI Agents)

Want to add support for a new open-source or authorized Android app/game without rebuilding Asa Forge?

- **Step-by-step Authoring Guide (Indonesian & Templates):** [docs/AFMOD_AFTARGET_AUTHORING_GUIDE.md](docs/AFMOD_AFTARGET_AUTHORING_GUIDE.md)
- **AI Coding Agent Skill:** [skills/asa-forge-mod-author/SKILL.md](skills/asa-forge-mod-author/SKILL.md)
- **Live Reference Examples:**
  - Open-source 3-split game (libGDX): [`external-demo/shattered-pixel-dungeon.target.json`](external-demo/shattered-pixel-dungeon.target.json) + [`external-demo/mod-spd-toolkit/`](external-demo/mod-spd-toolkit/)
  - Single-APK pure-JVM app: [`external-demo/offline-notes.target.json`](external-demo/offline-notes.target.json) + [`external-demo/mod-notes-accessibility/`](external-demo/mod-notes-accessibility/)
  - Lua & Native C-ABI modules: [`sample-modules/`](sample-modules/)

---

## Project Structure

```text
asa-forge/
├── asa-guard/              # 4-axis AsaGuard evaluator, Ed25519 trust store, ELF 16 KB & ZIP guards (MPL-2.0)
├── asa-module/             # .afmod v1/v2 parser/builder, dynamic matcher, registry, history & rollback vault (MPL-2.0)
├── asa-core/               # Generic APK/split inspector (.md/.txt), clean-baseline packager, apksig v2/v3, CLI (MPL-2.0)
├── asa-bridge-sdk/         # Public AsaModuleEntry / AsaBridgeContext contract API v1–v3 (Apache-2.0)
├── asa-bridge-runtime/     # Context-ready AppComponentFactory runtime bridge & Safe Mode Recovery (MPL-2.0)
├── asa-bridge-native/      # C++17 C-ABI & embedded Lua 5.4.7 host runtime (MPL-2.0)
├── asa-launcher/           # Android 16 Material Day/Night Production Launcher (MPL-2.0)
├── skills/                 # AI Agent skills (asa-forge-mod-author)
├── external-demo/          # Zero-rebuild external .aftarget & .afmod reference implementations
├── targets/                # Self-owned sandbox test targets (Single, Multi-Split, Lua/C++)
├── sample-modules/         # Reference .afmod modules (native, overlay, Lua, zero-rebuild, split-probe)
├── assets/branding/        # Official Asa Forge vector branding assets (Separate Brand Rights)
└── docs/                   # Authoring guide, architecture specs & verification reports
```

---

## Official Signing & Trust Anchors

- **Official Release Signer**: `CN=Asa Forge Official, O=AsaForge, C=ID`  
  `SHA-256: CA:E7:5D:FA:99:2A:9A:C5:03:41:98:E5:FF:B8:99:37:0C:4C:8A:4B:F5:F3:23:53:29:DA:26:85:3B:46:D4:EE`
- **Built-in Official Ed25519 Module Publisher**:  
  `SHA-256: 14:5D:BF:91:04:E7:DB:7E:BE:30:3A:32:D3:3C:0C:83:34:76:41:FE:5D:AF:77:77:51:CF:34:AD:7D:83:7C:56`

---

## Licensing

| Component | License | Details |
|---|---|---|
| **AsaLauncher / AsaCore / AsaGuard / AsaModule / AsaBridge Runtime & Native** | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaBridge SDK** (`asa-bridge-sdk/`) | **Apache-2.0** | [asa-bridge-sdk/LICENSE](asa-bridge-sdk/LICENSE) — permissive with explicit patent grant |
| **Independent `.afmod` Modules** | **Author's Choice** | Independent modules built against `asa-bridge-sdk` may use any open-source or proprietary license |
| **Asa Forge Name & Logo** | **Separate Rights** | Reserved by Karisyono — see [TRADEMARKS.md](TRADEMARKS.md) |

See [NOTICE](NOTICE) for third-party dependency notices and [SECURITY.md](SECURITY.md) for security disclosure policy.

---

## Author & Maintainer

- **Developer**: Karisyono (`arisyn@outlook.co.id`)

## Documentation

- [Changelog](CHANGELOG.md)
- [v2.2.4 Runtime Audit & Root Cause Report](docs/V2.2.4_RUNTIME_AUDIT_AND_ROOT_CAUSE_REPORT.md)
- [Guide: Authoring `.aftarget` & `.afmod`](docs/AFMOD_AFTARGET_AUTHORING_GUIDE.md)
- [AI Agent Skill: `asa-forge-mod-author`](skills/asa-forge-mod-author/SKILL.md)
- [v2.0.0 Test & Benchmark Report](docs/V2_TEST_AND_BENCHMARK_REPORT.md)
- [Architecture & Specification](docs/ASA_FORGE_PLAN.md)
- [Trademark & Brand Policy](TRADEMARKS.md)
- [Security Policy](SECURITY.md)
