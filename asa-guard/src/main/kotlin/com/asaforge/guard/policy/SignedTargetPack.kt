/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.policy

import com.asaforge.guard.security.SafeZipGuard
import com.asaforge.guard.security.Sha256Util
import com.asaforge.guard.trust.AfmodSignatureVerifier
import com.asaforge.guard.trust.PublisherTrustStore
import com.asaforge.guard.trust.SignatureVerificationReport
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.PrivateKey
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class TargetPackException(message: String) : IllegalArgumentException(message)

data class VerifiedTargetPack(
    val descriptor: TargetDescriptor,
    val signatureReport: SignatureVerificationReport,
    val archiveSha256: String
)

/**
 * Ed25519-signed .aftarget container for distributing verified Target Registry descriptors offline.
 *
 * Security model:
 * - Ed25519 signs the exact raw UTF-8 bytes of target.json stored inside the ZIP.
 * - Rejects ZipSlip, ZipBomb, duplicate entries, unlisted entries, tampering, invalid signatures,
 *   and any prohibited modification scopes.
 * - Independent of target runtime barriers: a signed .aftarget still cannot authorize prohibited scopes
 *   or override VERIFIED_BARRIER findings from IntegritySignalScanner.
 */
object SignedTargetPack {
    private val ALLOWED_ENTRIES = setOf(
        "target.json",
        "META-INF/ASA_TARGET.sig",
        "META-INF/PUBLISHER.pub"
    )
    private const val MAX_PACK_BYTES = 2L * 1024L * 1024L

    fun isZipContainer(bytes: ByteArray): Boolean =
        bytes.size >= 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte() &&
            bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()

    fun buildSignedPack(
        rawTargetJsonBytes: ByteArray,
        publisherPrivateKey: PrivateKey,
        publisherPublicKeyDer: ByteArray
    ): ByteArray {
        // Validate descriptor schema & prohibited scopes before signing
        TargetRegistryStore.parseDescriptorJson(rawTargetJsonBytes)
        val sigBytes = AfmodSignatureVerifier.signRawManifestBytes(rawTargetJsonBytes, publisherPrivateKey)

        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            fun put(name: String, content: ByteArray) {
                zos.putNextEntry(ZipEntry(name).apply { time = 0L })
                zos.write(content)
                zos.closeEntry()
            }
            put("target.json", rawTargetJsonBytes)
            put("META-INF/ASA_TARGET.sig", sigBytes)
            put("META-INF/PUBLISHER.pub", publisherPublicKeyDer)
        }
        return baos.toByteArray()
    }

    fun parseAndVerify(
        packBytes: ByteArray,
        builtinTrustedFingerprints: Set<String> = PublisherTrustStore.BUILTIN_TRUSTED_FINGERPRINTS,
        userPinnedFingerprints: Set<String> = emptySet(),
        requireValidSignature: Boolean = true
    ): VerifiedTargetPack {
        val archiveSha = Sha256Util.hex(packBytes)
        val entries = SafeZipGuard.readValidatedEntries(
            inputStream = ByteArrayInputStream(packBytes),
            maxEntries = 8,
            maxTotalUncompressedBytes = MAX_PACK_BYTES
        )

        for (name in entries.keys) {
            if (name !in ALLOWED_ENTRIES) {
                throw TargetPackException("Unexpected entry '$name' inside .aftarget archive.")
            }
        }
        val rawJson = entries["target.json"]
            ?: throw TargetPackException("Missing target.json in .aftarget archive.")
        val sigBytes = entries["META-INF/ASA_TARGET.sig"]
            ?: throw TargetPackException("Missing META-INF/ASA_TARGET.sig in .aftarget archive.")
        val pubBytes = entries["META-INF/PUBLISHER.pub"]
            ?: throw TargetPackException("Missing META-INF/PUBLISHER.pub in .aftarget archive.")

        val sigReport = AfmodSignatureVerifier.verifyRawManifestBytes(
            rawManifestBytes = rawJson,
            signatureBase64Bytes = sigBytes,
            publicKeyEncoded = pubBytes,
            builtinTrustedFingerprints = builtinTrustedFingerprints,
            userPinnedFingerprints = userPinnedFingerprints
        )
        if (requireValidSignature && !sigReport.signatureValid) {
            throw SecurityException("Invalid Ed25519 signature on .aftarget pack: ${sigReport.error}")
        }

        val descriptor = TargetRegistryStore.parseDescriptorJson(rawJson)
        return VerifiedTargetPack(
            descriptor = descriptor,
            signatureReport = sigReport,
            archiveSha256 = archiveSha
        )
    }
}
