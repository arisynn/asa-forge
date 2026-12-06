# Security Policy

## Architectural Security Principles

**Asa Forge** (`com.asaforge.launcher`) is designed as an **offline-first, fail-closed** modular Android 16 ARM64 platform:

- **Zero `INTERNET` Permission**: The launcher never connects to remote servers or transmits telemetry.
- **No Code Execution Inside Launcher Process**: `.afmod` DEX and native `.so` payloads are verified strictly as data (`AsaGuard`) and never loaded via `DexClassLoader` or `System.load()` inside `com.asaforge.launcher`.
- **Strict Format & Archive Hardening**: Rejects ZIP path traversal, ZIP bombs, duplicate entries, duplicate JSON keys, oversized manifests, unaligned native libraries (enforces Android 16 16 KB ELF alignment), and tampered payload SHA-256 hashes.
- **Orthogonal Trust & Target Authorization**:
  - `PublisherTrustStore` verifies Ed25519 digital signatures against built-in or explicitly user-pinned publisher fingerprints.
  - `TargetAuthorizationPolicy` enforces a fail-closed **`READ_ONLY_INSPECT`** default for third-party packages without official authorization, completely independent of publisher trust.

## Reporting a Vulnerability

If you discover a security vulnerability in Asa Forge (such as a signature verification bypass, archive parser issue, or keystore handling flaw), please report it responsibly via email rather than opening a public issue:

- **Maintainer**: Karisyono
- **Email**: `arisyn@outlook.co.id`

Please include reproduction steps, affected component (`asa-guard`, `asa-module`, `asa-core`, `asa-bridge-runtime`, or `asa-launcher`), and version number.
