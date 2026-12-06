<p align="center">
  <img src="assets/branding/asa_forge_readme_banner.svg" alt="Asa Forge — Beyond the original." width="100%" />
</p>

# Asa Forge (`v1.0.0`)

> **Beyond the original.**  
> Independent, offline-first, non-root modular Android 16 ARM64 (`.afmod`) application platform.

---

## Highlights

- **100% Offline-First & Zero Backend**: Zero `INTERNET` permission in `com.asaforge.launcher`, zero cloud dependency, zero telemetry.
- **Zero-Rebuild `.afmod` Modules**: Import cryptographically signed `.afmod` archives offline via Android Storage Access Framework (SAF) without ever rebuilding the launcher APK.
- **Android 16 ARM64 Non-Root Native**:
  - 16 KB ELF page alignment (`zipalign -P 16 4`, `max-page-size=16384`).
  - Full **Base APK & True Multi-Split APK** support (verified with Google `bundletool` multi-split `.aab` bundles via atomic `PackageInstaller.Session`).
  - Strict APK Signing Scheme **v2 + v3** via official Google `apksig`.
- **Fail-Closed 4-Pillar Architecture**:
  - **`asa-core`**: Streaming APK/split inspector, clean-baseline multi-module packager, 16 KB aligned ZIP writer, APK v2/v3 signer.
  - **`asa-module`**: `.afmod` ZIP format parser/builder, Ed25519 signature verification, dependency resolver, offline multi-version registry, install history & same-signer APK rollback vault.
  - **`asa-bridge-sdk` / `asa-bridge-runtime`**: Context-ready `AppComponentFactory` delegation & lifecycle coordinator for authorized sandbox targets.
  - **`asa-guard`**: Strict duplicate-key-rejecting JSON parser, ZIP-bomb/path-traversal guards, 16 KB ELF validator, Ed25519 `PublisherTrustStore`, and orthogonal fail-closed `TargetAuthorizationPolicy`.
- **Target Authorization Policy**:
  - Publisher trust is strictly separated from target authorization.
  - Self-owned authorized sandboxes (`com.asaforge.sandbox.basic`, `com.asaforge.sandbox.split`) are enabled for full patching.
  - Unregistered third-party targets remain permanently **`READ_ONLY_INSPECT`** (fail-closed).

---

## Project Structure

```text
asa-forge/
├── asa-guard/              # Integrity, Ed25519 trust store, ELF 16 KB & target auth policy (MPL-2.0)
├── asa-module/             # .afmod parser/builder, registry, deps, history & APK rollback vault (MPL-2.0)
├── asa-core/               # APK/split inspector, clean-baseline packager, apksig v2/v3 signer, CLI (MPL-2.0)
├── asa-bridge-sdk/         # Public AsaModuleEntry / AsaBridgeContext contract (Apache-2.0)
├── asa-bridge-runtime/     # Context-ready AppComponentFactory runtime bridge (MPL-2.0)
├── asa-launcher/           # Android 16 Obsidian + Electric Purple launcher UI (MPL-2.0)
├── targets/                # Authorized self-owned sandbox test targets (Single & Multi-Split)
├── sample-modules/         # External .afmod reference modules (native, overlay, zero-rebuild, split-probe)
├── assets/branding/        # Official Asa Forge vector branding assets (Separate Brand Rights)
└── docs/                   # Architecture blueprint & hardware verification log
```

---

## Official Signing & Trust Anchors

- **Official Release Signer**: `CN=Asa Forge Official, O=AsaForge, C=ID`  
  `SHA-256: CA:E7:5D:FA:99:2A:9A:C5:03:41:98:E5:FF:B8:99:37:0C:4C:8A:4B:F5:F3:23:53:29:DA:26:85:3B:46:D4:EE`
- **Built-in Official Ed25519 Module Publisher**:  
  `SHA-256: 14:5D:BF:91:04:E7:DB:7E:BE:30:3A:32:D3:3C:0C:83:34:76:41:FE:5D:AF:77:77:51:CF:34:AD:7D:83:7C:56`

---

## Licensing

Asa Forge uses a dual-tier open-source licensing model designed to protect core platform improvements while giving external module developers full freedom:

| Component | License | Details |
|---|---|---|
| **AsaLauncher** (`asa-launcher/`) | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaCore** (`asa-core/`) | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaGuard** (`asa-guard/`) | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaModule** (`asa-module/`) | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaBridge Runtime** (`asa-bridge-runtime/`) | **MPL-2.0** | [LICENSE](LICENSE) — file-level copyleft |
| **AsaBridge SDK** (`asa-bridge-sdk/`) | **Apache-2.0** | [asa-bridge-sdk/LICENSE](asa-bridge-sdk/LICENSE) — permissive with explicit patent grant |
| **Independent `.afmod` Modules** | **Author's Choice** | Independent modules built against `asa-bridge-sdk` may use any open-source or proprietary license |
| **Asa Forge Name & Logo** | **Separate Rights** | Reserved by Karisyono — see [TRADEMARKS.md](TRADEMARKS.md) |

See [NOTICE](NOTICE) for third-party dependency notices and [SECURITY.md](SECURITY.md) for security disclosure policy.

---

## Author & Maintainer

- **Developer**: Karisyono
- **Email**: `arisyn@outlook.co.id`

## Documentation

- [Architecture & Specification (`docs/ASA_FORGE_PLAN.md`)](docs/ASA_FORGE_PLAN.md)
- [Hardware Verification Log (`docs/ASA_FORGE_PROGRESS.md`)](docs/ASA_FORGE_PROGRESS.md)
- [Trademark & Brand Policy (`TRADEMARKS.md`)](TRADEMARKS.md)
- [Security Policy (`SECURITY.md`)](SECURITY.md)
