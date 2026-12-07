/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard

import com.asaforge.guard.policy.AuthorizationBasis
import com.asaforge.guard.policy.ScopePolicyViolationException
import com.asaforge.guard.policy.SignedTargetPack
import com.asaforge.guard.policy.TargetPackException
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.security.ZipSecurityException
import com.asaforge.guard.trust.AfmodSignatureVerifier
import com.asaforge.guard.trust.PublisherTrustLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class SignedTargetPackTest {

    private val validTargetJson = """
        {
          "schemaVersion": 1,
          "packageName": "org.example.app",
          "displayName": "Example App",
          "hostContract": "JVM_APP_COMPONENT_FACTORY",
          "authorization": {
            "basis": "OPEN_SOURCE_PERMISSIVE",
            "reference": "MIT"
          },
          "allowedScopes": ["UI_CUSTOMIZATION", "ACCESSIBILITY"]
        }
    """.trimIndent().toByteArray(StandardCharsets.UTF_8)

    @Test
    fun buildsAndVerifiesEd25519SignedTargetPack() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val pubDer = kp.public.encoded
        val fp = Sha256Util.colonHex(Sha256Util.digestBytes(pubDer))

        val packBytes = SignedTargetPack.buildSignedPack(validTargetJson, kp.private, pubDer)
        assertTrue(SignedTargetPack.isZipContainer(packBytes))

        val verified = SignedTargetPack.parseAndVerify(
            packBytes = packBytes,
            builtinTrustedFingerprints = setOf(fp),
            requireValidSignature = true
        )
        assertEquals("org.example.app", verified.descriptor.packageName)
        assertEquals(AuthorizationBasis.OPEN_SOURCE_PERMISSIVE, verified.descriptor.authorizationBasis)
        assertEquals(PublisherTrustLevel.TRUSTED_BUILTIN, verified.signatureReport.trustLevel)
    }

    @Test(expected = SecurityException::class)
    fun rejectsTamperedSignedTargetPack() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val sig = AfmodSignatureVerifier.signRawManifestBytes(validTargetJson, kp.private)
        val tamperedJson = String(validTargetJson, StandardCharsets.UTF_8)
            .replace("Example App", "Tampered App")
            .toByteArray(StandardCharsets.UTF_8)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("target.json")); z.write(tamperedJson); z.closeEntry()
            z.putNextEntry(ZipEntry("META-INF/ASA_TARGET.sig")); z.write(sig); z.closeEntry()
            z.putNextEntry(ZipEntry("META-INF/PUBLISHER.pub")); z.write(kp.public.encoded); z.closeEntry()
        }
        SignedTargetPack.parseAndVerify(baos.toByteArray(), requireValidSignature = true)
    }

    @Test(expected = TargetPackException::class)
    fun rejectsUnlistedEntryInTargetPack() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val sig = AfmodSignatureVerifier.signRawManifestBytes(validTargetJson, kp.private)
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("target.json")); z.write(validTargetJson); z.closeEntry()
            z.putNextEntry(ZipEntry("META-INF/ASA_TARGET.sig")); z.write(sig); z.closeEntry()
            z.putNextEntry(ZipEntry("META-INF/PUBLISHER.pub")); z.write(kp.public.encoded); z.closeEntry()
            z.putNextEntry(ZipEntry("evil.dex")); z.write(ByteArray(8)); z.closeEntry()
        }
        SignedTargetPack.parseAndVerify(baos.toByteArray(), requireValidSignature = true)
    }

    @Test(expected = ZipSecurityException::class)
    fun rejectsZipSlipInTargetPack() {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { z ->
            z.putNextEntry(ZipEntry("../escape.json")); z.write(validTargetJson); z.closeEntry()
        }
        SignedTargetPack.parseAndVerify(baos.toByteArray(), requireValidSignature = false)
    }

    @Test
    fun rejectsProhibitedScopeInSignedTargetPack() {
        val kp = AfmodSignatureVerifier.generateEd25519KeyPair()
        val badJson = """
            {
              "schemaVersion": 1,
              "packageName": "org.example.bad",
              "displayName": "Bad",
              "authorization": { "basis": "SELF_OWNED_SANDBOX" },
              "allowedScopes": ["DRM_INTEGRITY_BYPASS"]
            }
        """.trimIndent().toByteArray(StandardCharsets.UTF_8)
        try {
            SignedTargetPack.buildSignedPack(badJson, kp.private, kp.public.encoded)
            fail("Expected ScopePolicyViolationException")
        } catch (_: ScopePolicyViolationException) {
            // expected
        }
    }
}
