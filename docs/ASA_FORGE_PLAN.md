# Asa Forge — Master Architecture & Implementation Plan (`ASA_FORGE_PLAN.md`)

> **Platform Name**: **Asa Forge**  
> **Tagline**: *Beyond the original.*  
> **Package ID**: `com.asaforge.launcher` (installed side-by-side with WildRE Patcher `v0.1.1`)  
> **Visual Identity**: Obsidian Black & Electric Purple (Minimalist Futuristic)  
> **Plan Revision**: `v1.1 (Approved with 10 Architectural Revisions)`  
> **Baseline Checkpoint**: WildRE Patcher `v0.1.1` (`commit e6a64c8`, Git tag `v0.1.1-wildre`, CI Run `#47657758894`, verified `PATCHED_AND_VERIFIED` on Android 16 ARM64 non-root offline)  
> **Target Environment**: Android 16 (`compileSdk=36`, `targetSdk=36`, `minSdk=28`), ARM64 (`arm64-v8a`, 16 KB ELF page alignment), non-root, **100% offline-first, zero backend, zero `INTERNET` permission**  
> **Governance & Compliance**: Strictly authorized/sandbox target profiles only for patching; *The Wild Darkness* (`com.ctugames.km2`) permanently enforced as **READ-ONLY inspection** until an official/authorized integration path exists; zero third-party proprietary code reuse; zero integrity/DRM/license/billing bypasses.

---

## 1. Arsitektur Sistem Lengkap

**Asa Forge** memisahkan tanggung jawab menjadi **4 pilar modular inti** ditambah aplikasi antarmuka (`AsaLauncher`) dan modul-modul eksternal (`.afmod`) yang **tidak pernah dieksekusi di dalam proses launcher**.

### 1.1 High-Level Component Diagram

```mermaid
flowchart TD
    subgraph UI["AsaLauncher (com.asaforge.launcher — Offline Android 16 UI)"]
        NAV["4-Tab Shell: Apps | Modules | History | Diagnostics"]
        SAF["SAF Document Picker (.afmod Import / Export)"]
        INSTUI["3-Step Replace Orchestrator (Patch from Clean Baseline -> Uninstall -> Install)"]
    end

    subgraph Guard["AsaGuard (Orthogonal Security, Trust & Authorization Gates)"]
        ZIPDEF["SafeZipInspector (Anti-ZipSlip, Anti-ZipBomb, Anti-Duplicate, Strict JSON)"]
        SIGVER["PublisherTrustEngine (Ed25519 over exact manifest.json bytes + Trust Store)"]
        POLICY["TargetAuthorizationPolicy (Fail-Closed Target Profiles — Separate from Trust)"]
        COMPAT["CompatibilityMatrixEngine (ABI, SDK, Target Version, API Level)"]
    end

    subgraph Mod["AsaModule (Module SDK, Registry, 5-State Lifecycle & Clean Baselines)"]
        AFMOD["AfmodParser (.afmod Container Reader)"]
        REG["ModuleRegistry (INSTALLED / SELECTED / PENDING_CHANGES / ACTIVE / FAILED)"]
        DEP["DependencyResolver (Topological Sort, Conflict & Cycle Detection)"]
        BASE["CleanBaselineVault (Immutable Unpatched SplitSet + APK Rollback Snapshots)"]
    end

    subgraph Core["AsaCore (APK Inspection, Clean-Baseline Packaging, Alignment, Signing, Install)"]
        INSP["ApkInspector & SplitApkManager (Base + Split Discovery)"]
        AXML["AxmlManifestEditor (UTF-8 / UTF-16 Binary AXML)"]
        PACK["MultiModulePackager (Always Builds from Clean Baseline — Zero Accumulation)"]
        ALIGN["AlignedApkZipWriter (Streaming 4B .arsc/.dex + 16KB .so Alignment)"]
        SIGN["SigningManager (TEE/AndroidKeyStore-Wrapped Local PKCS#12 + apksig v1/v2/v3)"]
        PKGINST["InstallationManager (PackageInstaller.Session Multi-Split)"]
    end

    subgraph TargetProc["Authorized Target Process (Isolated — e.g. com.asaforge.sandbox.*)"]
        BRIDGE["AsaBridge Runtime (Defers Module Init Until Application Context Is Attached)"]
        MODA["Enabled .afmod #1 (AsaModuleEntry + ARM64 16KB .so)"]
        MODB["Enabled .afmod #2 (AsaModuleEntry + Assets/Config)"]
        HOST["Original Host AppComponentFactory (Delegated Safely)"]
        BRIDGE --> HOST
        BRIDGE --> MODA
        BRIDGE --> MODB
    end

    SAF --> AFMOD
    AFMOD --> ZIPDEF
    ZIPDEF --> SIGVER
    SIGVER --> REG
    UI --> REG
    UI --> INSP
    INSP --> POLICY
    POLICY --> COMPAT
    REG --> DEP
    BASE --> PACK
    DEP --> PACK
    PACK --> AXML
    PACK --> ALIGN
    ALIGN --> SIGN
    SIGN --> BASE
    SIGN --> PKGINST
    PKGINST -. "User-Confirmed Android Install" .-> TargetProc
```

### 1.2 Invarian Keamanan & Arsitektur Wajib

1. **Zero Module Execution in Launcher**: `com.asaforge.launcher` memperlakukan `.afmod` semata-mata sebagai **data biner pasif (ZIP bytes)**. Launcher **tidak pernah** memanggil `DexClassLoader`, `InMemoryDexClassLoader`, `PathClassLoader`, atau `System.load()` terhadap konten `.afmod`.
2. **Lifecycle `AsaBridge` Menunggu `Application Context` Siap (Revisi #1)**:
   - Di Android, `AppComponentFactory.instantiateApplication()` dipanggil **sebelum** `Application.attachBaseContext()` selesai (sehingga `app.assets`, `app.filesDir`, `app.packageManager`, dan `app.applicationContext` masih `null` / melempar `NullPointerException`).
   - **Desain aman `AsaBridge`**:
     1. `AsaBridgeComponentFactory.instantiateApplication()` **hanya** membuat instance `Application` melalui delegasi host asli dan menyimpan referensi `Application` + `ClassLoader` tanpa memanggil `onModuleInit()`.
     2. Inisialisasi modul (`AsaRuntimeCoordinator.initializeOnce(Application app)`) dipicu pada titik paling awal di mana `app.baseContext != null` — yaitu melalui **non-exported bootstrap hook** (`AsaBridgeInitProvider.onCreate()` yang dijamin Android berjalan tepat *sesudah* `Application.attachBaseContext()` dan *sebelum* `Application.onCreate()`, dilengkapi *idempotent fallback* pada `AsaBridgeComponentFactory.instantiateActivity()` sebelum `Activity.onCreate()` apabila host tidak memiliki provider tambahan).
     3. Pada titik tersebut, `context.getApplication().getAssets()`, `getFilesDir()`, dan `getPackageManager()` dijamin **100% siap digunakan** oleh setiap `AsaModuleEntry`.
3. **Batas Realistis Isolasi Crash (`try/catch` vs. Native Signals) (Revisi #2)**:
   - Blok `try/catch (Throwable)` di `AsaRuntimeCoordinator` **hanya** mengisolasi *managed JVM/ART exceptions* (`RuntimeException`, `UnsatisfiedLinkError`, `NoClassDefFoundError`, `SecurityException`) dan menandai modul bersangkutan sebagai `FAILED` beserta stack trace diagnostik.
   - `try/catch` **TIDAK dapat mengisolasi native crash** (sinyal POSIX seperti `SIGSEGV`, `SIGABRT`, `SIGBUS` di dalam kode C/C++ `.so`), yang akan langsung menghentikan seluruh proses aplikasi target oleh kernel Linux. Mitigasi crash native bergantung pada verifikasi ketat ELF `AArch64` + alignment `16 KB`, trust penerbit, pembatasan permukaan native, serta kemampuan **APK Rollback** ke snapshot stabil sebelumnya.
4. **Clean Baseline Re-Packaging — Zero Payload Accumulation (Revisi #10)**:
   - Sebelum patch pertama pada target sandbox mana pun, `CleanBaselineVault` menangkap dan menyimpan salinan permanen **unpatched original SplitSet** di `filesDir/baselines/<packageName>/` (diverifikasi `hasAsaForgeRuntime == false` dan SHA-256 terkunci).
   - **Setiap perubahan konfigurasi modul** (tambah modul, hapus modul, ganti versi, enable/disable) **selalu** membangun ulang paket target **dari Clean Baseline** tersebut — tidak pernah menumpuk `classes5.dex` / `classes6.dex` atau `.so` usang di atas APK yang sudah pernah di-patch!
5. **Pemisahan Tegas Publisher Trust vs. Target Authorization (Revisi #8)**:
   - **Publisher Trust (`PublisherTrustEngine`)** menjawab *"Siapa yang menandatangani `.afmod` ini dan apakah isinya utuh?"* (`TRUSTED_BUILTIN`, `TRUSTED_USER_PINNED`, `UNTRUSTED`).
   - **Target Authorization (`TargetAuthorizationPolicy`)** menjawab *"Apakah Asa Forge diizinkan memodifikasi paket target ini?"* (`AUTHORIZED_SANDBOX` vs. `READ_ONLY_INSPECT`).
   - Kedua dimensi ini **ortogonal dan independen**: bahkan modul `.afmod` berstatus `TRUSTED_BUILTIN` (ditandatangani kunci resmi Asa Forge sendiri) **tetap diblokir total** jika menargetkan `com.ctugames.km2` atau paket pihak ketiga mana pun yang tidak memiliki otorisasi (`fail-closed` & `READ-ONLY` by default).

### 1.3 Model 5-Status Siklus Hidup Modul (Revisi #6)

`AsaModule` dan UI membedakan secara tegas **5 status** berikut agar pengguna selalu memahami perbedaan antara konfigurasi di launcher vs. apa yang benar-benar aktif di target:

| Status | Arti Teknis | Lokasi Sumber Kebenaran |
|---|---|---|
| **`INSTALLED`** | File `.afmod` lolos semua cek keamanan `AsaGuard` dan tersimpan di `ModuleRegistry`, namun belum dipilih untuk target. | `ModuleRegistry` (Launcher) |
| **`SELECTED`** | Pengguna mengaktifkan toggle modul ini dalam profil konfigurasi target di launcher. | `ModuleRegistry` (Launcher) |
| **`PENDING_CHANGES`** | Daftar modul/versi `SELECTED` di launcher **berbeda** dari `assets/asaforge/runtime-config.json` pada APK target yang terpasang saat ini (**butuh Re-Package dari Clean Baseline + Install** agar berlaku). | Diff antara `ModuleRegistry` vs. APK target terpasang |
| **`ACTIVE`** | Modul benar-benar dimuat di dalam proses target sandbox (`AsaBridge` menyelesaikan `onModuleInit` tanpa error). | Runtime state / diagnostik target sandbox |
| **`FAILED`** | Modul gagal dimuat atau mengalami exception pada `onModuleInit` / `loadNativeLibrary` / verifikasi kompatibilitas (alasan lengkap tercatat). | `AsaGuard` / runtime telemetry target |

---

## 2. Struktur Modul Gradle

```text
patcher/ (evolusi inkremental dari v0.1.1 setelah tag Git v0.1.1-wildre)
├── settings.gradle.kts
├── build.gradle.kts
├── gradle.properties
│
├── asa-guard/                     # Pure Kotlin/JVM: SafeZip, Strict JSON, Ed25519 Trust, Target Policy, Compat
│   └── src/{main,test}/kotlin/com/asaforge/guard/
│       ├── policy/                # TargetProfile, TargetAuthorizationPolicy, WildDarknessReadOnlyValidator
│       ├── security/              # SafeZipGuard, StrictJsonParser (rejects duplicate keys), Elf16KbValidator
│       ├── trust/                 # PublisherTrustStore, AfmodSignatureVerifier (Ed25519)
│       └── compat/                # CompatibilityEvaluator, CompatReport
│
├── asa-module/                    # Pure Kotlin/JVM: .afmod format, 5-State Registry, Deps, Clean Baseline, Rollback
│   └── src/{main,test}/kotlin/com/asaforge/module/
│       ├── format/                # AfmodManifest, AfmodParser, AfmodBuilder, AfmodPackage
│       ├── registry/              # ModuleRegistryStore, ModuleLifecycleState, VersionManager
│       ├── deps/                  # DependencyResolver, ConflictDetector
│       └── vault/                 # CleanBaselineVault, ApkRollbackManager, InstallHistoryStore
│
├── asa-core/                      # Pure Kotlin/JVM: APK Inspector, Split Manager, AXML, Clean-Baseline Packager, Signer
│   └── src/{main,test}/kotlin/com/asaforge/core/
│       ├── inspector/             # ApkInspector, AxmlManifestParser
│       ├── split/                 # SplitApkManager
│       ├── packager/              # AxmlManifestEditor, AlignedApkZipWriter (streaming), MultiModulePackager
│       ├── signing/               # SigningManager (apksig v1/v2/v3 + Keystore)
│       └── cli/                   # AsaForgeCli (CI pack-afmod / verify-afmod / patch-authorized / inspect)
│
├── asa-bridge-sdk/                # Zero-dependency Java library (API 28-36) for external .afmod authors
│   └── src/main/java/com/asaforge/bridge/sdk/
│       ├── AsaApiVersion.java     # CURRENT = 1
│       ├── AsaModuleEntry.java
│       ├── AsaBridgeContext.java
│       └── AsaModuleStatus.java
│
├── asa-bridge-runtime/            # Clean DEX payload bundled into asa-launcher assets (assembled via assembleRelease)
│   └── src/main/java/com/asaforge/bridge/runtime/
│       ├── AsaBridgeComponentFactory.java
│       ├── AsaBridgeInitProvider.java      # Runs after Application.attachBaseContext(), before Application.onCreate()
│       ├── AsaRuntimeConfig.java
│       └── AsaRuntimeCoordinator.java
│
├── asa-launcher/                  # Android 16 ARM64 Offline App (com.asaforge.launcher)
│   └── src/main/
│       ├── AndroidManifest.xml    # ZERO INTERNET; allowBackup=false; REQUEST_INSTALL/DELETE_PACKAGES
│       ├── res/drawable/          # Original Asa Forge vector logo, adaptive icon, Obsidian/Purple styling
│       └── java/com/asaforge/launcher/
│           ├── security/          # KeystorePassphraseVault (AndroidKeyStore AES-GCM Hardware-Backed)
│           ├── ui/                # 4-Tab Shell (Apps, Modules, History, Diagnostics) + Import Modal
│           ├── installer/         # InstallationManager (Multi-Split PackageInstaller.Session)
│           └── saf/               # SafModuleImporter & SafExporter
│
├── targets/
│   ├── sandbox-basic/             # Self-owned single-APK target (com.asaforge.sandbox.basic)
│   └── sandbox-split/             # Self-owned AAB -> bundletool TRUE multi-split target (com.asaforge.sandbox.split)
│
└── sample-modules/
    ├── mod-hello-native/          # Clean-room .afmod #1 (AsaModuleEntry + ARM64 16KB C++ .so)
    └── mod-zero-rebuild-proof/    # External .afmod #2 built AFTER asa-launcher APK to prove zero-rebuild import
```

---

## 3. Spesifikasi Module SDK (`AsaBridge`) dan Format Eksternal `.afmod`

### 3.1 Struktur Kontainer ZIP `.afmod`

```text
hello-native-1.0.0.afmod (ZIP — UTF-8, no symlinks, no ZIP encryption)
├── manifest.json                  # WAJIB — exact raw UTF-8 bytes signed by Ed25519
├── META-INF/
│   ├── ASA_SIGNATURE.sig          # WAJIB — Base64(Ed25519_Sign(privKey, raw_bytes_of_manifest.json))
│   └── PUBLISHER.pub              # WAJIB — Ed25519 SubjectPublicKeyInfo (PEM/DER)
├── dex/
│   └── module.dex                 # OPSIONAL — DEX payload (valid magic dex\n035..041\0)
├── lib/
│   └── arm64-v8a/
│       └── lib<name>.so           # OPSIONAL — ARM64 ELF64 (EM_AARCH64, semua PT_LOAD p_align >= 0x4000)
├── assets/
│   └── <moduleId>/...             # OPSIONAL — aset statis terisolasi per moduleId
└── config/
    └── defaults.json              # OPSIONAL — konfigurasi bawaan modul
```

### 3.2 Standar Byte Kanonis Signature & Contoh `manifest.json` Konsisten (Revisi #7)

- **Satu Standar Byte Tunggal untuk Ed25519**: Tanda tangan di `META-INF/ASA_SIGNATURE.sig` **selalu** dihitung atas **exact raw bytes `manifest.json` sebagaimana tersimpan di dalam entri ZIP** (tidak ada re-serialisasi ulang sebelum verifikasi).
- **Strict JSON Parser (Anti-Duplicate Keys)**: `AsaGuard` mem-parsing `manifest.json` menggunakan *strict streaming JSON tokenizer/parser* yang:
  1. **Menolak keras duplicate JSON keys** pada kedalaman objek mana pun (`DuplicateJsonKeyException`), mencegah serangan *parser differential* di mana verifier membaca key pertama sementara runtime membaca key kedua.
  2. Memaksa decoding UTF-8 ketat (`CodingErrorAction.REPORT`) dan menolak *trailing tokens*.
- **Contoh `manifest.json` dengan ukuran & SHA-256 yang 100% konsisten secara matematis**:
  - `dex/module.dex`: `3876` bytes (contoh aktual DEX `v0.1.1`), SHA-256 `72e3c3e22c29947e06c1023b9a984d955d1eb8c89e2bc98c205b181f6c4596d8`
  - `lib/arm64-v8a/libsample_hello.so`: `4376` bytes (contoh aktual `.so` 16 KB `v0.1.1`), SHA-256 `7963da5e2f0809ea00a4e73e9b10b7c4f3666dceb50707ba5807a79b3f36381e`
  - `config/defaults.json`: `43` bytes (`{"enabled":true,"bannerPrefix":"AsaForge"}\n`), SHA-256 `7aa69574eb078c8ce3ad61ad8257353323673ee9da48356158356ca7cf528805`

```json
{
  "schemaVersion": 1,
  "moduleId": "com.asaforge.mod.hello_native",
  "name": "Hello Native Banner",
  "version": "1.0.0",
  "versionCode": 100,
  "author": "Asa Forge Team",
  "publisherId": "asaforge-official-dev",
  "description": "Clean-room ARM64 native telemetry module for authorized sandbox targets.",
  "minAsaApiVersion": 1,
  "maxAsaApiVersion": 1,
  "target": {
    "packageName": "com.asaforge.sandbox.basic",
    "compatibleVersionCodes": [1, 2],
    "minTargetSdk": 28
  },
  "supportedAbis": ["arm64-v8a"],
  "entrypoint": {
    "moduleClass": "com.asaforge.samples.hello.HelloNativeModule",
    "nativeLibraries": ["sample_hello"]
  },
  "dependencies": [],
  "payloads": [
    {
      "path": "dex/module.dex",
      "type": "DEX",
      "size": 3876,
      "sha256": "72e3c3e22c29947e06c1023b9a984d955d1eb8c89e2bc98c205b181f6c4596d8"
    },
    {
      "path": "lib/arm64-v8a/libsample_hello.so",
      "type": "NATIVE_LIB",
      "abi": "arm64-v8a",
      "size": 4376,
      "sha256": "7963da5e2f0809ea00a4e73e9b10b7c4f3666dceb50707ba5807a79b3f36381e"
    },
    {
      "path": "config/defaults.json",
      "type": "CONFIG",
      "size": 43,
      "sha256": "7aa69574eb078c8ce3ad61ad8257353323673ee9da48356158356ca7cf528805"
    }
  ]
}
```

### 3.3 Kontrak `AsaBridge` Module SDK (`com.asaforge.bridge.sdk`)

```java
package com.asaforge.bridge.sdk;

import android.app.Activity;
import android.app.Application;

public final class AsaApiVersion {
    public static final int CURRENT = 1;
}

public interface AsaModuleEntry {
    /**
     * Dipanggil HANYA setelah Application.attachBaseContext() selesai
     * (dijamin context.getApplication().getAssets()/getFilesDir() sudah siap).
     * Exception JVM diisolasi oleh AsaRuntimeCoordinator; native POSIX signals tidak dapat ditangkap try/catch.
     */
    void onModuleInit(AsaBridgeContext context);

    default void onActivityCreated(Activity activity, AsaBridgeContext context) {}
    default void onActivityDestroyed(Activity activity) {}
    default String getDiagnosticSummary() { return "active"; }
}
```

---

## 4. Security Threat Model & Pengelolaan Keystore

### 4.1 Threat Matrix (`TM-01`–`TM-09`)

| ID | Ancaman | Mitigasi di Asa Forge | Verifikasi |
|---|---|---|---|
| **TM-01** | **ZipSlip / Path Traversal** | `SafeZipGuard` menolak `..`, leading `/`/`\`, null byte, dan memvalidasi canonical path + whitelist prefix direktori. | `SafeZipGuardTest.rejectsZipSlip` |
| **TM-02** | **ZIP Bomb / OOM** | Streaming byte counter membatasi uncompressed total `<= 128 MB`, max entries `<= 512`, rasio kompresi `<= 100:1`. | `SafeZipGuardTest.rejectsZipBomb` |
| **TM-03** | **Duplicate ZIP Entry / Duplicate JSON Key** | Deteksi duplikat entri ZIP (case-insensitive) + `StrictJsonParser` menolak duplicate key di semua level objek `manifest.json`. | `SafeZipGuardTest` + `StrictJsonParserTest` |
| **TM-04** | **Code Execution in Launcher** | Launcher tidak pernah memakai `DexClassLoader`/`System.load` pada `.afmod`. Diverifikasi oleh static CI check. | CI static audit step |
| **TM-05** | **Payload Tampering / Bad Signature** | Ed25519 atas exact raw bytes `manifest.json` + SHA-256 & byte-length check atas seluruh payload (extra unlisted entry ditolak). | `AfmodSignatureVerifierTest` |
| **TM-06** | **Publisher Trust Confusion vs. Target Authorization** | `PublisherTrustStore` dan `TargetAuthorizationPolicy` dipisahkan penuh; modul `TRUSTED_BUILTIN` tetap diblokir pada `com.ctugames.km2` & target non-otorisasi. | `TargetAuthorizationPolicyTest` |
| **TM-07** | **Native Crash (SIGSEGV/SIGABRT)** | Tidak mengklaim `try/catch` sebagai proteksi native; mitigasi via cek ELF `AArch64` + 16 KB alignment (`0x4000`), publisher trust, dan APK rollback. | `Elf16KbValidatorTest` |
| **TM-08** | **Keystore Compromise / Backup Leak (Revisi #4)** | `asaforge_local.p12` disimpan `0600` di `filesDir/keystore/` dengan passphrase acak 256-bit yang dibungkus oleh **AndroidKeyStore (`AES/GCM/NoPadding`, hardware TEE/StrongBox)**; `android:allowBackup="false"` dan `dataExtractionRules` mengecualikan `keystore/`. | Unit & device keystore round-trip test |
| **TM-09** | **Payload Accumulation / Dirty Repack (Revisi #10)** | `MultiModulePackager` selalu membaca dari `CleanBaselineVault` (unpatched original) — dilarang mem-patch APK yang sudah berisi `assets/asaforge/runtime-config.json`. | `CleanBaselineRepackTest` |

### 4.2 Pengelolaan Keystore Pasca Perubahan Package ID & Rollback Reality (Revisi #4 & #5)

- **Keystore Independen & Side-by-Side (`com.asaforge.launcher` vs. `com.wildre.patcher`)**:
  - `com.asaforge.launcher` memiliki `filesDir` dan kunci penandatangan lokal RSA-2048 sendiri (passphrase dibungkus AndroidKeyStore AES-GCM), sementara `com.wildre.patcher` (`v0.1.1`) tetap terpasang dan berfungsi secara **side-by-side** tanpa saling menimpa data.
  - Menyediakan fitur opsional **Export / Import Encrypted Keystore Backup** (berbasis passphrase pilihan pengguna via SAF) apabila pengguna ingin memindahkan identitas signing ke perangkat lain.
- **Pemisahan Tegas APK Rollback vs. App-Data Recovery (Revisi #5)**:
  - **APK Rollback**: Mengembalikan salinan APK/SplitSet pre-patch (Clean Baseline) atau snapshot hasil patch stabil sebelumnya melalui `PackageInstaller`.
  - **Batasan Keras Android Non-Root (Tanpa Janji Palsu)**:
    - *In-place rollback tanpa hilang data* **HANYA** berlaku antara dua build yang ditandatangani oleh **kunci lokal `Asa Forge` yang sama** (mis. rollback dari Modul v1.1 -> Modul v1.0 atau ke versi baseline yang ditandatangani kunci lokal yang sama).
    - Jika kembali ke APK original yang bertanda tangan berbeda (mis. Gradle debug key atau Play Store signer), Android **mewajibkan uninstall terlebih dahulu**, yang **menghapus permanen `/data/data/<target>/`**. **Asa Forge TIDAK menjanjikan pemulihan app-data setelah uninstall** dan selalu menampilkan peringatan eksplisit sebelum langkah uninstall.

---

## 5. Identitas Visual & UI/UX Wireframe

### 5.1 Palet Obsidian Black & Electric Purple + Logo Vektor Original
- **Obsidian Black**: `#09090E` (latar), `#12121C` (surface), `#1A1A29` (elevated), `#26263A` (border).
- **Electric Purple**: `#8B5CF6` (primary), `#A855F7` (glow), `#22D3EE` (tech tag cyan), `#10B981` (verified emerald), `#F59E0B` (read-only/pending amber), `#F43F5E` (failed/danger rose).
- **Logo Vektor Original (`ic_asa_forge_logo.xml`)**: *Obsidian Hex Shield* dengan monogram geometris "A" berbentuk paron tempa (*Anvil*) dan *Forge Spark* Electric Purple — 100% orisinal.

### 5.2 Wireframe 4-Tab + Status 5-State

```text
+--------------------------------------------------+
| [LOGO]  ASA FORGE              [API v1 • OFFLINE]|
|         Beyond the original.                     |
+--------------------------------------------------+
| [APPS]     [MODULES]     [HISTORY]  [DIAGNOSTICS]|
+--------------------------------------------------+
| TAB 1: APPS                                      |
|  • Sandbox Basic  [AUTHORIZED] [PENDING_CHANGES] |
|    2 Selected • 1 Active • Baseline Locked ✓     |
|  • Sandbox Split  [AUTHORIZED] [2 SPLITS • BUNDLE]|
|    1 Selected • 1 Active • Baseline Locked ✓     |
|  • The Wild Darkness [READ-ONLY] [4 SPLITS]      |
|    v1.4.31 • ORIGINAL_PLAY_STORE • Inspect Only  |
+--------------------------------------------------+
| TAB 2: MODULES                  [+ Import .afmod]|
|  • Hello Native v1.0.0   [ACTIVE ✓]   [TRUSTED]  |
|  • Zero-Rebuild v1.0.0   [PENDING ●]  [TRUSTED]  |
|  • Legacy Tool  v0.9.0   [INSTALLED]  [PINNED]   |
|  • Broken Mod   v0.1.0   [FAILED ✕]   [View Log] |
+--------------------------------------------------+
| TAB 3: HISTORY & APK ROLLBACK                    |
|  • Notice: Switching signers requires uninstall  |
|    and clears app data (APK rollback != data).   |
|  • [Restore Same-Signer Patched Snapshot]        |
|  • [Restore Original Pre-Patch Baseline (Fresh)] |
+--------------------------------------------------+
```

---

## 6. Strategi Migrasi Zero-Destructive dari WildRE v0.1.1

1. **Git Tag Checkpoint**: `git tag -a v0.1.1-wildre e6a64c8` + push ke `origin` sebelum menyentuh kode apa pun.
2. **Side-by-Side Coexistence**: `com.asaforge.launcher` adalah package ID baru sehingga `WildRE Patcher v0.1.1` tetap utuh berdampingan di perangkat pengguna.
3. **Migrasi Inkremental per Milestone (M1 -> M5)**: Tidak ada *big-bang rewrite*; kode v0.1.1 yang sudah terbukti lulus E2E (`AxmlManifestEditor`, `AlignedApkZipWriter`, `SigningManager`, `ApkInspector`, `SplitApkManager`, `InstallationManager`) dipertahankan dan dievolusikan bertahap sambil menjaga CI hijau pada setiap commit.
4. **Dokumentasi Progres Aktual**: Setiap hasil build, hash SHA-256, output CI, dan verifikasi perangkat nyata dicatat secara kronologis pada **`ASA_FORGE_PROGRESS.md`**.

---

## 7. Roadmap Implementasi Bertahap & Exit Gates

| Milestone | Ruang Lingkup | Exit Gate Wajib (CI + Perangkat Android 16 ARM64) |
|---|---|---|
| **M1 — Checkpoint & Rebranding** | Tag Git `v0.1.1-wildre` pada `e6a64c8`; package `com.asaforge.launcher` (*Asa Forge — Beyond the original*); tema Obsidian Black / Electric Purple + logo vektor orisinal; `KeystorePassphraseVault` (AndroidKeyStore AES-GCM); `CleanBaselineVault` dasar (cegah penumpukan `classesN.dex`); side-by-side dengan WildRE v0.1.1. | CI hijau (`apksigner v3`, `zipalign -P 16`, 0 `INTERNET`); terpasang side-by-side di Android 16; `com.ctugames.km2` read-only valid; target uji lulus `PATCHED_AND_VERIFIED` dari Clean Baseline. |
| **M2 — Modular Core & `AsaBridge` v1** | Pisahkan Gradle menjadi `:asa-guard`, `:asa-module`, `:asa-core`, `:asa-bridge-sdk`, `:asa-bridge-runtime`, `:asa-launcher`; profil target generik; `AsaBridgeInitProvider` + `AsaBridgeComponentFactory` (inisialisasi sesudah `Application Context` siap); 2 modul berjalan bersamaan dalam 1 target sandbox (`com.asaforge.sandbox.basic`). | Nol dependensi siklik; kedua modul melapor `ACTIVE` dengan `Application.getAssets()` terverifikasi valid di perangkat Android 16. |
| **M3 — `.afmod`, Security Hardening & Zero-Rebuild Proof** | `AfmodParser`/`Builder`, `SafeZipGuard`, `StrictJsonParser` (tolak duplicate keys), Ed25519 signature over raw `manifest.json`, `PublisherTrustStore` terpisah dari `TargetAuthorizationPolicy`, SAF import offline. **Bukti Zero-Rebuild (Revisi #9)**: build `.afmod` baru *setelah* `asa-launcher.apk` final, verifikasi **SHA-256 `asa-launcher.apk` identik**, impor via SAF, patch & jalankan pada target sandbox. | Seluruh negative security tests lulus; hash `asa-launcher.apk` sebelum & sesudah pembuatan modul baru **100% identik**; modul baru berjalan `ACTIVE` di Android 16. |
| **M4 — Full Module Manager UI, 5-State Lifecycle & APK Rollback** | Antarmuka 4-tab lengkap, 5 status (`INSTALLED`/`SELECTED`/`PENDING_CHANGES`/`ACTIVE`/`FAILED`), multi-version manager, export `.afmod`, installation history, APK rollback (dengan peringatan tegas data vs APK), diagnostic log export. | Seluruh alur UI, state transition `PENDING_CHANGES -> ACTIVE`, dan APK rollback terverifikasi di Android 16. |
| **M5 — True Multi-Split Testing via `bundletool` (Revisi #3)** | Bangun `:targets:sandbox-split` sebagai `.aab` -> hasilkan **true multi-split APKs** (`base-master.apk` + `base-arm64_v8a.apk` + density/lang splits) menggunakan Google **`bundletool`** di GitHub Actions CI; uji full multi-split inspection, clean-baseline re-packaging, uniform signing, dan `PackageInstaller.Session` multi-split di Android 16. | Multi-split `bundletool` APK lolos `apksigner v3` + `zipalign -P 16` pada semua split dan berjalan `PATCHED_AND_VERIFIED` di perangkat Android 16 ARM64 nyata. |

---

## 8. Test Matrix & Acceptance Criteria

- **CI Automated**:
  - `:asa-guard:test`: ZipSlip, ZipBomb, Duplicate ZIP Entry, Duplicate JSON Key, Tampered Payload, Invalid Ed25519 Sig, Untrusted Publisher vs. Authorized Target orthogonality, ELF non-16KB rejection, `com.ctugames.km2` blocked with `PatchPolicyException`.
  - `:asa-module:test`: `.afmod` parse/build, 5-state transitions (`INSTALLED -> SELECTED -> PENDING_CHANGES -> ACTIVE / FAILED`), dependency sort/cycle/collision, clean baseline immutability (2x consecutive repack never creates `classes5.dex` accumulation!).
  - `:asa-core:test` + CI E2E: AXML UTF-8/UTF-16, streaming `AlignedApkZipWriter`, `bundletool` multi-split uniform signing, `apksigner verify`, `zipalign -c -v -P 16 4`, zero `INTERNET` permission, zero `DexClassLoader`/`System.load` in launcher.
  - **Zero-Rebuild Proof CI Gate**: Record `SHA256(asa-launcher.apk)` -> build new `.afmod` -> verify `SHA256(asa-launcher.apk)` unchanged -> verify CLI/launcher packages new `.afmod` cleanly.
- **Android 16 ARM64 Device Acceptance**:
  - Setiap milestone yang memengaruhi runtime/UI diuji langsung pada perangkat Android 16 ARM64 non-root dan didokumentasikan bukti aktualnya (`SHA-256`, `logcat`, screenshot) di `ASA_FORGE_PROGRESS.md`.

---

## 9. Risiko Teknis & Estimasi Resource

- **Heap / RAM Repackaging**: Menggunakan *streaming copy* 64 KB di `AlignedApkZipWriter` untuk mencegah OOM pada APK besar.
- **Multi-Split `bundletool` di CI**: Mengunduh `bundletool-all.jar` resmi Google (Apache-2.0) pada runner `ubuntu-latest` CI (0 MB di Termux lokal).
- **AndroidKeyStore Compatibility**: Fallback terkendali pada JVM unit tests (`InMemoryPassphraseProvider`) sementara di Android 16 runtime selalu memakai `AndroidKeyStore` hardware-backed `AES/GCM/NoPadding`.
- **OEM HyperOS `PackageInstaller`**: Mempertahankan alur 3-langkah persisten (*Build from Clean Baseline* -> *Uninstall if Signer Differs* -> *Install Saved Output*) dengan verifikasi manual yang ramah pengguna.

---

## 10. Strategi Backward Compatibility

- **Dual Versioning**: `ASA_API_VERSION` (monotonik integer untuk kontrak `AsaBridge`) + `manifest.json` `schemaVersion` (dengan upcaster otomatis).
- **Binary-Compatible SDK Evolution**: Metode baru pada `AsaModuleEntry` wajib `default` method; metode `AsaBridgeContext` hanya bersifat aditif (tidak ada penghapusan/breaking change tanpa periode depresiasi >= 2 major API).
- **Keystore & Vault Compatibility**: Format keystore PKCS#12 + `dbSchemaVersion` pada metadata `registry.json` & `history.json` dengan migrasi *backup-before-migrate*.
