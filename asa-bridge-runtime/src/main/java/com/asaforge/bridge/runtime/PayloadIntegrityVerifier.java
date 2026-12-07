/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.bridge.runtime;

import android.app.Application;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Self-verifies Asa Forge's own injected payloads against assets/asaforge/patch-manifest.json
 * using SHA-256 hashes (offline-only, read-only).
 */
public final class PayloadIntegrityVerifier {
    public static final String PATCH_MANIFEST_ASSET_PATH = "asaforge/patch-manifest.json";

    public interface EntryStreamProvider {
        InputStream openEntry(String apkEntryPath) throws Exception;
    }

    public static final class IntegrityCheckResult {
        public final String status; // INTEGRITY_OK, INTEGRITY_MISMATCH, NO_MANIFEST, ERROR
        public final int checkedCount;
        public final int matchedCount;
        public final List<String> missingEntries;
        public final List<String> mismatchedEntries;
        public final String summary;

        public IntegrityCheckResult(
            String status,
            int checkedCount,
            int matchedCount,
            List<String> missingEntries,
            List<String> mismatchedEntries,
            String summary
        ) {
            this.status = status;
            this.checkedCount = checkedCount;
            this.matchedCount = matchedCount;
            this.missingEntries = Collections.unmodifiableList(new ArrayList<>(missingEntries));
            this.mismatchedEntries = Collections.unmodifiableList(new ArrayList<>(mismatchedEntries));
            this.summary = summary;
        }

        public boolean isOk() {
            return "INTEGRITY_OK".equals(status);
        }
    }

    private PayloadIntegrityVerifier() {}

    public static IntegrityCheckResult verifyApplication(final Application app) {
        if (app == null || app.getAssets() == null) {
            return new IntegrityCheckResult(
                "NO_MANIFEST", 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList(),
                "Context belum siap"
            );
        }
        String manifestJson = readAssetText(app, PATCH_MANIFEST_ASSET_PATH);
        if (manifestJson == null || manifestJson.trim().isEmpty()) {
            return new IntegrityCheckResult(
                "NO_MANIFEST", 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList(),
                "patch-manifest.json tidak ditemukan (APK lama)"
            );
        }

        ZipFile baseZip = null;
        final java.util.Map<String, ZipFile> splitZips = new java.util.HashMap<>();
        try {
            android.content.pm.ApplicationInfo ai = app.getApplicationInfo();
            String srcDir = ai != null ? ai.sourceDir : null;
            if (srcDir != null && !srcDir.isEmpty()) {
                File f = new File(srcDir);
                if (f.isFile() && f.canRead()) {
                    baseZip = new ZipFile(f);
                }
            }
            if (ai != null && ai.splitSourceDirs != null) {
                for (String splitPath : ai.splitSourceDirs) {
                    if (splitPath == null || splitPath.isEmpty()) continue;
                    File sf = new File(splitPath);
                    if (sf.isFile() && sf.canRead()) {
                        ZipFile sz = new ZipFile(sf);
                        splitZips.put(sf.getName().toLowerCase(Locale.US), sz);
                    }
                }
            }
            final ZipFile finalBaseZip = baseZip;
            return verifyManifestJson(manifestJson, new EntryStreamProvider() {
                @Override
                public InputStream openEntry(String apkEntryPath) throws Exception {
                    int colonIdx = apkEntryPath.indexOf(':');
                    if (colonIdx > 0) {
                        String splitName = apkEntryPath.substring(0, colonIdx).toLowerCase(Locale.US);
                        String innerPath = apkEntryPath.substring(colonIdx + 1);
                        ZipFile targetZip = ("base.apk".equals(splitName))
                            ? finalBaseZip
                            : splitZips.get(splitName);
                        if (targetZip != null) {
                            ZipEntry ze = targetZip.getEntry(innerPath);
                            if (ze != null) {
                                return targetZip.getInputStream(ze);
                            }
                        }
                        return null;
                    }
                    if (apkEntryPath.startsWith("assets/")) {
                        String rel = apkEntryPath.substring("assets/".length());
                        try {
                            return app.getAssets().open(rel);
                        } catch (Throwable ignored) {
                            // Fall through to ZipFile if available
                        }
                    }
                    if (finalBaseZip != null) {
                        ZipEntry ze = finalBaseZip.getEntry(apkEntryPath);
                        if (ze != null) {
                            return finalBaseZip.getInputStream(ze);
                        }
                    }
                    return null;
                }
            });
        } catch (Throwable t) {
            return new IntegrityCheckResult(
                "ERROR", 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList(),
                "Gagal verifikasi: " + t.getClass().getSimpleName() + ": " + t.getMessage()
            );
        } finally {
            if (baseZip != null) {
                try { baseZip.close(); } catch (Throwable ignored) {}
            }
            for (ZipFile sz : splitZips.values()) {
                try { sz.close(); } catch (Throwable ignored) {}
            }
        }
    }

    public static IntegrityCheckResult verifyManifestJson(String manifestJson, EntryStreamProvider provider) {
        if (manifestJson == null || manifestJson.trim().isEmpty()) {
            return new IntegrityCheckResult(
                "NO_MANIFEST", 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList(),
                "patch-manifest.json kosong"
            );
        }
        try {
            JSONObject root = new JSONObject(manifestJson);
            JSONObject hashes = root.optJSONObject("payloadSha256");
            if (hashes == null || hashes.length() == 0) {
                return new IntegrityCheckResult(
                    "NO_MANIFEST", 0, 0,
                    Collections.<String>emptyList(), Collections.<String>emptyList(),
                    "Daftar hash payload kosong"
                );
            }

            List<String> missing = new ArrayList<>();
            List<String> mismatched = new ArrayList<>();
            int checked = 0;
            int matched = 0;

            Iterator<String> keys = hashes.keys();
            while (keys.hasNext()) {
                String path = keys.next();
                String expected = hashes.optString(path, "").trim().toLowerCase(Locale.US);
                if (expected.isEmpty()) continue;
                checked++;
                InputStream is = null;
                try {
                    is = provider.openEntry(path);
                    if (is == null) {
                        missing.add(path);
                        continue;
                    }
                    String actual = sha256Hex(is);
                    if (expected.equals(actual)) {
                        matched++;
                    } else {
                        mismatched.add(path);
                    }
                } catch (Throwable e) {
                    missing.add(path);
                } finally {
                    if (is != null) {
                        try { is.close(); } catch (Throwable ignored) {}
                    }
                }
            }

            boolean ok = checked > 0 && missing.isEmpty() && mismatched.isEmpty();
            String status = ok ? "INTEGRITY_OK" : "INTEGRITY_MISMATCH";
            String summary = ok
                ? (matched + "/" + checked + " payload SHA-256 valid")
                : (matched + "/" + checked + " valid (" + missing.size() + " hilang, " + mismatched.size() + " berubah)");
            return new IntegrityCheckResult(status, checked, matched, missing, mismatched, summary);
        } catch (Throwable t) {
            return new IntegrityCheckResult(
                "ERROR", 0, 0,
                Collections.<String>emptyList(), Collections.<String>emptyList(),
                "Parse manifest gagal: " + t.getClass().getSimpleName()
            );
        }
    }

    public static String sha256Hex(InputStream is) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] buf = new byte[16 * 1024];
        int n;
        while ((n = is.read(buf)) > 0) {
            md.update(buf, 0, n);
        }
        byte[] digest = md.digest();
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static String readAssetText(Application app, String assetPath) {
        try (InputStream is = app.getAssets().open(assetPath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return null;
        }
    }
}
