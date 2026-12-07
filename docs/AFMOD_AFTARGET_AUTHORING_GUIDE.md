# Panduan Membuat `.aftarget` & `.afmod` — Asa Forge v2.2.3

> Panduan praktis untuk **developer manusia** maupun **AI coding agent**.  
> Seluruh alur dirancang agar modul dapat dipasang di Asa Forge **tanpa pernah rebuild Launcher APK** (*Zero-Rebuild*).

---

## 1. Gambaran Cepat (Mental Model)

Di Asa Forge ada **2 file eksternal** yang saling melengkapi:

| File | Fungsi | Kapan Dibutuhkan |
|---|---|---|
| **`.target.json`** / **`.aftarget`** | Mendeklarasikan **aplikasi target** (package name, dasar otorisasi, ABI, rentang `versionCode`, multi-split, scope modifikasi yang diizinkan). `.aftarget` adalah versi `.target.json` yang sudah dibungkus & ditandatangani Ed25519. | Setiap kali menambahkan dukungan untuk aplikasi/game baru yang belum terdaftar di Target Registry. |
| **`.afmod`** | Paket modul modifikasi (ZIP bertanda tangan Ed25519 berisi `manifest.json`, `classes.dex`, opsional `.so` ARM64 16 KB aligned, skrip Lua, konfigurasi JSON, dan aset). | Untuk setiap fitur/mod yang ingin dipasang ke target. |

### Alur Kerja End-to-End

```text
1. Inspeksi APK di Asa Forge (atau CLI) -> Ekspor laporan .md / .txt
       │
       ▼
2. Cek kelayakan target (otorisasi + struktur DEX/engine + AsaGuard)
       │
       ▼
3. Buat <app>.target.json -> validasi & sign menjadi <app>.aftarget
       │
       ▼
4. Buat modul Java/Kotlin (implements AsaModuleEntry) -> kompilasi ke DEX
       │
       ▼
5. Kemas & sign menjadi <mod>.afmod (v2, --compat-versions any atau spesifik)
       │
       ▼
6. Verifikasi dry-run (verify-target-pack, verify-afmod, patch-afmod)
       │
       ▼
7. Import .aftarget & .afmod di Asa Forge Launcher -> Patch & Sign -> Install
```

---

## 2. Aturan Kepatuhan AsaGuard (Wajib Dibaca)

AsaGuard memisahkan **4 sumbu evaluasi** secara tegas:

1. **Kebijakan (`PolicyDecision`)** — Ruang lingkup berikut **selalu ditolak (`POLICY_DENIED`)**:
   - `MONETIZATION_BILLING` (manipulasi IAP/pembayaran/mata uang berbayar)
   - `PAID_CONTENT_BYPASS` (membuka konten berbayar/entitlement tanpa izin)
   - `AUTH_SERVER_MANIPULATION` (manipulasi autentikasi/server)
   - `MULTIPLAYER_CHEAT` (cheat multiplayer/kompetitif)
   - `DRM_INTEGRITY_BYPASS` (melewati DRM atau pengecekan integritas runtime)
2. **Otorisasi (`AuthorizationBasis`)** — Pilih **jujur** sesuai status aplikasi:
   - `SELF_OWNED_SANDBOX` — aplikasi milik sendiri
   - `OPEN_SOURCE_PERMISSIVE` — aplikasi open-source dengan lisensi permisif/copyleft (GPL, MIT, Apache-2.0, MPL-2.0, BSD, dll.)
   - `EXPLICIT_OWNER_AUTHORIZATION` — ada izin tertulis dari pemilik/developer aplikasi
   - `UNVERIFIED_THIRD_PARTY` — aplikasi pihak ketiga tanpa izin (**dilarang memalsukan** basis lain; akan berstatus `AUTHORIZATION_REQUIRED`)
3. **Teknis (`TechnicalAssessment`)** — Kecocokan ABI, rentang `versionCode`, kelengkapan split, keberadaan DEX, dan `verifiedBarriers`.
4. **Indikasi Statis (`ProtectionIndications`)** — Hanya bersifat informatif (*non-blocking*).

**Scope modifikasi yang diizinkan (`ModificationScope`):**
- `LOCAL_GAMEPLAY`
- `LOCAL_ITEMS_INVENTORY`
- `UI_CUSTOMIZATION`
- `PERFORMANCE_OPTIMIZATION`
- `ACCESSIBILITY`
- `OFFLINE_QOL`

---

## 3. Langkah 1 — Inspeksi APK Target

Gunakan **APK Inspector** bawaan Asa Forge sebelum menulis 1 baris kode pun:

- **Lewat Asa Forge Launcher (HP):**  
  `Library` -> pilih aplikasi (atau ketuk `Import APK` untuk `.apk`/`.apks`/`.xapk`) -> `Inspeksi APK & Ekspor (.md / .txt)` -> `Ekspor .md`.
- **Lewat CLI:**
  ```bash
  # Jalankan menggunakan JAR/APK Asa Forge CLI
  java -cp asa-core-all.jar com.asaforge.core.cli.AsaForgeCliKt inspect \
    --export-md target_inspect.md \
    --export-txt target_inspect.txt \
    /path/ke/apk_atau_folder_split
  ```

Dari laporan `target_inspect.md`, catat 6 data kunci ini:
1. `Package Name` & `versionCode`
2. `ABI` (mis. `arm64-v8a` atau `noarch`) & jumlah `Splits` (`1` = single APK, `>1` = multi-split)
3. `Engine / Stack` (mis. `Android JVM / DEX`, `libGDX`, `Unity (IL2CPP)`, `Flutter`, dll.)
4. `AppComponentFactory` (kosong, `CoreComponentFactory`, atau custom — Asa Forge otomatis melakukan *chaining*)
5. **Keterbacaan DEX** (`Readable / Unobfuscated` vs `Ter-obfuscate R8/ProGuard`)
6. **Analisis Potensi Mod (Statis)** — kandidat per kategori (item/inventory/crafting, mata uang non-premium, level/EXP/stats, HP/stamina/kesulitan, kecepatan permainan, kamera/grafis/FPS, kontrol/gamepad, config lokal, UI/tema/aksesibilitas) beserta bukti class/field/method, kesulitan, risiko crash, keyakinan, status lokal/server, dan pemisahan sistem pembelian/autentikasi/integritas.
7. **Class Utama, Fields & Methods** milik package aplikasi (bahan langsung untuk menentukan *hook* yang aman!)

---

## 4. Langkah 2 — Membuat `.target.json` dan `.aftarget`

### Template `<app>.target.json` (Schema v1)

```json
{
  "schemaVersion": 1,
  "packageName": "org.example.mygame",
  "displayName": "My Open-Source Game",
  "shortName": "MyGame",
  "kindLabel": "Open-Source Game",
  "engineFamily": "LIBGDX_JAVA_ANDROID",
  "hostContract": "JVM_APP_COMPONENT_FACTORY",
  "distributionChannel": "DIRECT_APK",
  "commercial": false,
  "authorization": {
    "basis": "OPEN_SOURCE_PERMISSIVE",
    "reference": "GPL-3.0 (https://github.com/example/mygame)"
  },
  "technicalProfile": {
    "requiredAbis": ["arm64-v8a"],
    "minTargetVersionCode": 100,
    "maxTargetVersionCode": 9999,
    "multiSplitSupported": true,
    "supportsLuaHost": false,
    "requiresNativeBridge": false
  },
  "allowedScopes": [
    "LOCAL_GAMEPLAY",
    "LOCAL_ITEMS_INVENTORY",
    "UI_CUSTOMIZATION",
    "PERFORMANCE_OPTIMIZATION",
    "ACCESSIBILITY",
    "OFFLINE_QOL"
  ],
  "verifiedBarriers": [],
  "description": "Short factual description of the target application.",
  "showInLauncherSwitcher": true
}
```

### Pilihan Nilai Enum Penting
- `hostContract`:
  - `JVM_APP_COMPONENT_FACTORY` — untuk sebagian besar aplikasi/game Android Java/Kotlin/libGDX
  - `EXPLICIT_ASA_BRIDGE` — untuk target yang memang memiliki integrasi AsaBridge eksplisit
  - `LUA_HOST_ADAPTER` — untuk target dengan Lua Host C-ABI (`supportsLuaHost: true`)
  - `NONE` — hanya bisa diinspeksi (*read-only*)
- `requiredAbis`: `["arm64-v8a"]` jika target memiliki `.so` ARM64, atau `[]` jika murni DEX (`noarch`).

### Validasi & Tandatangani Menjadi `.aftarget`

Buat kunci penerbit Ed25519 sekali saja (simpan kunci privat dengan aman, **jangan pernah commit ke Git**):

```bash
openssl genpkey -algorithm ED25519 -outform DER -out publisher_priv.pkcs8.der
openssl pkey -in publisher_priv.pkcs8.der -inform DER -pubout -outform DER -out publisher_pub.spki.der
```

Validasi & bungkus menjadi `.aftarget`:

```bash
# 1. Validasi struktur JSON
AsaForgeCli validate-target-descriptor mygame.target.json

# 2. Bungkus & tandatangani menjadi .aftarget
AsaForgeCli sign-target-pack \
  mygame.target.json \
  publisher_priv.pkcs8.der \
  publisher_pub.spki.der \
  mygame.aftarget

# 3. Verifikasi tanda tangan & uji kecocokan terhadap APK target
AsaForgeCli verify-target-pack --allow-unpinned-test-key mygame.aftarget
AsaForgeCli inspect-target --allow-unpinned-test-key --target-descriptor mygame.aftarget /path/ke/apk_target
```

> Catatan: Saat pengguna mengimpor `.aftarget` atau `.afmod` yang ditandatangani dengan kunci Ed25519 Anda sendiri (bukan kunci resmi bawaan Asa Forge), Asa Forge akan menampilkan dialog **Setujui Penerbit** satu kali lengkap dengan sidik jari SHA-256 kunci publik Anda.

---

## 5. Langkah 3 — Membuat Modul `.afmod`

### 5.1 Kontrak Entry Point (`AsaModuleEntry`)

Tambahkan `compileOnly(project(":asa-bridge-sdk"))` (atau JAR `asa-bridge-sdk`, lisensi **Apache-2.0**). Implementasikan `com.asaforge.bridge.sdk.AsaModuleEntry`:

```java
package org.example.mod.toolkit;

import android.app.Activity;
import com.asaforge.bridge.sdk.AsaBridgeContext;
import com.asaforge.bridge.sdk.AsaModuleEntry;

public class MyToolkitModule implements AsaModuleEntry {
    private volatile boolean initialized = false;

    @Override
    public void onModuleInit(AsaBridgeContext context) {
        initialized = true;
        context.logInfo("MyToolkitModule initialized (API v" + context.getAsaApiVersion() + ")");
    }

    @Override
    public void onActivityResumed(Activity activity, AsaBridgeContext context) {
        if (!initialized || activity == null || activity.isFinishing()) return;
        // Pasang floating UI milik modul pada decorView (tanpa izin SYSTEM_ALERT_WINDOW!)
        // atau panggil API gameplay/UI lokal milik target secara aman di thread yang tepat.
    }

    @Override
    public void onActivityDestroyed(Activity activity) {
        // Bersihkan referensi View/Activity agar tidak memory leak.
    }

    @Override
    public String getDiagnosticSummary() {
        return "MyToolkitModule active";
    }
}
```

### 5.2 Aturan Emas Stabilitas Runtime

1. **Jangan minta izin `SYSTEM_ALERT_WINDOW`:** Pasang overlay/pill langsung ke `activity.getWindow().getDecorView()` lewat `decorView.post(...)` agar zero-permission dan otomatis ikut siklus hidup Activity.
2. **Thread safety untuk game engine:** Untuk game seperti libGDX/OpenGL, mutasi state game WAJIB dikirim ke *render/game thread* (misalnya lewat `Game.runOnRenderThread(Callback)` via `java.lang.reflect.Proxy`), bukan langsung dari Android UI thread.
3. **Pure-JVM vs Native/Lua Bridge:**
   - `context.registerDeclarativeOverlay(...)` dan `context.dispatchHostCommand(...)` berjalan melalui native C-ABI host (`supportsLuaHost: true` / `EXPLICIT_ASA_BRIDGE`).
   - Untuk aplikasi/game pure-JVM atau libGDX (`supportsLuaHost: false`), bangun overlay langsung di `onActivityResumed(...)` menggunakan Android Views standar (lihat referensi nyata di [`external-demo/mod-spd-toolkit`](../external-demo/mod-spd-toolkit/) dan [`external-demo/mod-notes-accessibility`](../external-demo/mod-notes-accessibility/)).
4. **Defensive reflection:** Selalu bungkus panggilan refleksi dengan `try/catch (Throwable)` dan log lewat `context.logError(...)`. Exception yang tidak tertangkap di `onModuleInit` akan tercatat oleh **Safe Mode Recovery** dan modul bisa dikarantina otomatis jika terjadi crash-loop berulang.
5. **Jika menyertakan `.so` native (opsional):** Kompilasi untuk `arm64-v8a` dengan `-Wl,-z,max-page-size=16384` (wajib 16 KB ELF alignment untuk Android 15/16).
6. **Gunakan `--compat-versions any` bila modul kompatibel lintas versi** (atau daftar eksplisit mis. `--compat-versions 930,931,932`), lalu batasi rentang versi target secara terpusat di `.target.json` (`minTargetVersionCode` / `maxTargetVersionCode`).

### 5.3 Kompilasi DEX & Kemas Menjadi `.afmod` (v2)

Cara tercepat untuk *scaffold* proyek awal:
```bash
AsaForgeCli scaffold-module org.example.mod.toolkit org.example.mygame ./my-mod-project
```

Setelah kode Java/Kotlin dikompilasi menjadi `.jar`/`.class`, ubah menjadi `classes.dex` dengan `d8` (dari Android Build-Tools):
```bash
d8 --min-api 28 --output ./out_dex \
  --lib "$ANDROID_HOME/platforms/android-36/android.jar" \
  my-module.jar
```

Kemas & tandatangani menjadi `.afmod` v2:
```bash
AsaForgeCli build-afmod-v2 \
  --scopes LOCAL_GAMEPLAY,UI_CUSTOMIZATION,OFFLINE_QOL \
  --compat-versions any \
  --max-api 3 \
  org.example.mod.toolkit \
  My_Game_Toolkit \
  1.0.0 \
  1 \
  org.example.mygame \
  org.example.mod.toolkit.MyToolkitModule \
  ./out_dex/classes.dex \
  - \
  - \
  - \
  - \
  - \
  publisher_priv.pkcs8.der \
  publisher_pub.spki.der \
  mod-mygame-toolkit-1.0.0.afmod
```

### 5.4 Operasi Entri APK Target: `addEntries`, `replaceEntries`, & `removeEntries` (v2.2.3+)

Mulai **v2.2.3**, `.afmod` mendukung penambahan, penggantian, dan penghapusan file secara langsung ke **path tujuan spesifik** di dalam `base.apk` maupun split APK (tidak terbatas di folder internal `assets/asaforge/modules/...`):

- **`--add-entry <[targetApk::]destinationPath=localFile>`** (bisa diulang): menambahkan file baru ke path tujuan (gagal jika file sudah ada di APK target).
- **`--replace-entry <[targetApk::]destinationPath=localFile>`** (bisa diulang): mengganti file yang sudah ada di path tujuan (gagal jika file tidak ditemukan di APK target).
- **`--remove-entries <csv>`** / **`--remove-entry <[targetApk::]destinationPath>`**: menghapus file dari APK (maks. 100 entri; jika `targetApk::` tidak ditulis, berlaku pada base & split yang cocok).
- **`--entry-ops-json <file.json>`**: memuat daftar `addEntries`, `replaceEntries`, dan `removeEntries` dari satu file JSON authoring.

**Contoh CLI (`build-afmod-v2`):**
```bash
AsaForgeCli build-afmod-v2 \
  --scopes LOCAL_GAMEPLAY,UI_CUSTOMIZATION,OFFLINE_QOL \
  --compat-versions any \
  --add-entry assets/custom/balance.json=./payloads/balance.json \
  --add-entry classes2.dex=./payloads/extra.dex \
  --add-entry lib/arm64-v8a/libcustom_ext.so=./payloads/libcustom_ext.so \
  --add-entry split_config.arm64_v8a.apk::res/raw/extra_clip.bin=./payloads/extra_clip.bin \
  --replace-entry assets/config/default.json=./payloads/patched_default.json \
  --replace-entry split_config.arm64_v8a.apk::lib/arm64-v8a/libfeature.so=./payloads/libfeature_16k.so \
  --remove-entries assets/obsolete.png,split_config.arm64_v8a.apk::res/raw/unused.bin \
  org.example.mod.toolkit My_Game_Toolkit 1.0.0 1 org.example.mygame \
  org.example.mod.toolkit.MyToolkitModule ./out_dex/classes.dex - - - - OVERLAY_UI,ASSETS \
  publisher_priv.pkcs8.der publisher_pub.spki.der mod-mygame-toolkit-1.0.0.afmod
```

**Contoh `manifest.json` di dalam `.afmod` (Schema v2, v2.2.3+):**
```json
{
  "schemaVersion": 2,
  "moduleId": "org.example.mod.toolkit",
  "name": "My Game Toolkit",
  "version": "1.0.0",
  "versionCode": 1,
  "author": "Asa Forge Author",
  "publisherId": "example-pub",
  "description": "Adds, replaces, and removes targeted APK entries safely.",
  "minAsaApiVersion": 2,
  "maxAsaApiVersion": 3,
  "target": { "packageName": "org.example.mygame", "compatibleVersionCodes": [] },
  "supportedAbis": ["arm64-v8a"],
  "requestedCapabilities": ["OVERLAY_UI", "ASSETS"],
  "modificationScopes": ["LOCAL_GAMEPLAY", "UI_CUSTOMIZATION", "OFFLINE_QOL"],
  "addEntries": [
    {
      "targetApk": "base.apk",
      "destinationPath": "assets/custom/balance.json",
      "payloadPath": "apk_entries/add/0000_balance.json",
      "size": 48,
      "sha256": "<sha256-hex>"
    }
  ],
  "replaceEntries": [
    {
      "targetApk": "split_config.arm64_v8a.apk",
      "destinationPath": "lib/arm64-v8a/libfeature.so",
      "payloadPath": "apk_entries/replace/0000_libfeature.so",
      "size": 65536,
      "sha256": "<sha256-hex>"
    }
  ],
  "removeEntries": [
    "assets/obsolete.png",
    { "targetApk": "split_config.arm64_v8a.apk", "destinationPath": "res/raw/unused.bin" }
  ],
  "entrypoint": { "moduleClass": "org.example.mod.toolkit.MyToolkitModule", "nativeLibraries": [] },
  "dependencies": [],
  "payloads": [
    { "path": "dex/module.dex", "type": "DEX", "size": 4096, "sha256": "<sha256-hex>" },
    { "path": "apk_entries/add/0000_balance.json", "type": "APK_ADD", "size": 48, "sha256": "<sha256-hex>" },
    { "path": "apk_entries/replace/0000_libfeature.so", "type": "APK_REPLACE", "size": 65536, "sha256": "<sha256-hex>" }
  ]
}
```

**Aturan Validasi & Keamanan Otomatis:**
- Path traversal (`..`, `.`, `//`, `\`, `:`), wildcard (`*`, `?`), karakter kontrol, duplikat path, dan collision antar modul ditolak otomatis.
- Metadata signature APK lama (`META-INF/MANIFEST.MF`, `*.SF`, `*.RSA`, `*.DSA`, `*.EC`, `stamp-cert-sha256`) **dilarang** ditambahkan/diganti secara manual; seluruh APK hasil patch selalu dibersihkan dari signature lama dan ditandatangani ulang (v2/v3) oleh `SigningManager`.
- `.dex` wajib memiliki magic DEX valid & disimpan *uncompressed* (4B aligned); `lib/arm64-v8a/*.so` wajib 16 KB ELF aligned & disimpan *uncompressed* (16 KB aligned); penggantian `AndroidManifest.xml` divalidasi AXML & `packageName`-nya lalu tetap disisipkan `AsaBridgeComponentFactory`; file `.json` divalidasi sintaks UTF-8 JSON.
- Jika tahap patching, signing, atau verifikasi SHA-256 gagal, **rollback otomatis** menjaga output APK sebelumnya tetap utuh.

**Penjelasan argumen posisi `build-afmod-v2` (15 argumen berurutan):**
1. `moduleId` — ID unik modul (mis. `org.example.mod.toolkit`)
2. `name` — Nama tampil (`_` otomatis diubah jadi spasi)
3. `version` — Versi string (mis. `1.0.0`)
4. `versionCode` — Integer versi modul (mis. `1`)
5. `targetPkg` — Package name aplikasi target
6. `entryClass` — Nama lengkap class yang mengimplementasikan `AsaModuleEntry`
7. `dexPath` — Path ke `classes.dex`
8. `soPathOrDash` — Path ke `.so` ARM64 16 KB aligned, atau `-` jika tidak ada
9. `cfgPathOrDash` — Path ke `default-config.json`, atau `-` jika tidak ada
10. `luaDirOrDash` — Folder berisi skrip `.lua`, atau `-` jika tidak ada
11. `assetsDirOrDash` — Folder aset tambahan modul, atau `-` jika tidak ada
12. `capsCsvOrDash` — Daftar capability dipisah koma, atau `-` jika tidak ada
13. `privKeyDer` — Kunci privat Ed25519 PKCS#8 DER
14. `pubKeyDer` — Kunci publik Ed25519 SPKI DER
15. `outAfmod` — Path output `.afmod`

---

## 6. Langkah 4 — Verifikasi Dry-Run Sebelum Dipasang di HP

Selalu lakukan verifikasi penuh sebelum membagikan modul:

```bash
# 1. Verifikasi integritas & tanda tangan .afmod
AsaForgeCli verify-afmod --allow-unpinned-test-key mod-mygame-toolkit-1.0.0.afmod

# 2. Uji patch end-to-end (termasuk multi-split & Google apksig verifier)
AsaForgeCli patch-afmod \
  --allow-unpinned-test-key \
  --target-descriptor mygame.aftarget \
  /path/ke/apk_atau_folder_split \
  /path/ke/asa-bridge-runtime.dex \
  ./out_patched \
  ./test_local_signer.p12 \
  mod-mygame-toolkit-1.0.0.afmod
```

Pastikan output menampilkan:
- `AFMOD_PATCH_SUCCESS`
- `ApkVerifierOK: true`

---

## 7. Contoh Referensi Nyata di Repositori Ini

| Contoh | Target | Modul |
|---|---|---|
| **Offline Notes** (Single APK, Pure JVM) | [`external-demo/offline-notes.target.json`](../external-demo/offline-notes.target.json) | [`external-demo/mod-notes-accessibility/`](../external-demo/mod-notes-accessibility/) |
| **Shattered Pixel Dungeon** (3-Split APK, libGDX, Open-Source GPL-3.0) | [`external-demo/shattered-pixel-dungeon.target.json`](../external-demo/shattered-pixel-dungeon.target.json) | [`external-demo/mod-spd-toolkit/`](../external-demo/mod-spd-toolkit/) |
| **Lua & Native C-ABI Modules** (API v2/v3) | Sandbox targets (`targets/`) | [`sample-modules/`](../sample-modules/) |

---

## 8. Pemecahan Masalah Umum

| Error / Gejala | Penyebab | Solusi |
|---|---|---|
| `PackagingCompatibilityException: versionCode=X (supported: [1, 2])` | Lupa flag `--compat-versions` saat menjalankan `build-afmod-v2` (default lama `[1, 2]`). | Tambahkan `--compat-versions any` atau cantumkan `versionCode` target yang sesuai. |
| `TargetAuthorizationException: DENY_UNREGISTERED` | `.aftarget` / `.target.json` belum diimpor di Asa Forge. | Impor `.aftarget` lewat `Settings -> Dynamic Target Registry` atau halaman detail aplikasi. |
| `TargetAuthorizationException: DENY_AUTHORIZATION` | `authorization.basis` bernilai `UNVERIFIED_THIRD_PARTY`. | Hanya target berizin (`SELF_OWNED_SANDBOX`, `OPEN_SOURCE_PERMISSIVE`, `EXPLICIT_OWNER_AUTHORIZATION`) yang dapat dipatch. |
| `ScopePolicyViolationException` | Modul mendeklarasikan scope terlarang (billing/IAP/DRM/multiplayer/auth). | Hapus scope & fitur terlarang; fokus hanya pada `ModificationScope` lokal yang sah. |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | APK asli terpasang dengan signer berbeda dari keystore lokal Asa Forge. | Uninstall versi original terlebih dahulu (Langkah 1 di halaman detail aplikasi), lalu Install Hasil Patch. |
| Modul masuk karantina **Safe Mode** | Modul melempar exception / menyebabkan crash-loop saat startup. | Periksa stack trace di `AF Info -> Safe Mode Recovery` atau logcat, perbaiki exception di modul, lalu aktifkan kembali. |
