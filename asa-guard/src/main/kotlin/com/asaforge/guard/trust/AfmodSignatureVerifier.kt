/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.trust

import com.asaforge.guard.security.Sha256Util
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

enum class PublisherTrustLevel {
    TRUSTED_BUILTIN,
    TRUSTED_USER_PINNED,
    UNTRUSTED_VALID_SIG,
    INVALID_SIGNATURE
}

data class SignatureVerificationReport(
    val signatureValid: Boolean,
    val publisherKeySha256: String,
    val trustLevel: PublisherTrustLevel,
    val error: String? = null
)

/**
 * Ed25519 publisher signature signer/verifier operating on exact raw UTF-8 bytes of manifest.json.
 * Uses an explicit BouncyCastleProvider instance to avoid Android built-in "BC" provider conflicts.
 */
object AfmodSignatureVerifier {
    private val bcProvider = BouncyCastleProvider()

    fun generateEd25519KeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("Ed25519", bcProvider)
        return kpg.generateKeyPair()
    }

    fun signRawManifestBytes(rawManifestBytes: ByteArray, privateKey: PrivateKey): ByteArray {
        val sig = Signature.getInstance("Ed25519", bcProvider)
        sig.initSign(privateKey)
        sig.update(rawManifestBytes)
        val rawSig = sig.sign()
        return Base64.getEncoder().encode(rawSig)
    }

    fun verifyRawManifestBytes(
        rawManifestBytes: ByteArray,
        signatureBase64Bytes: ByteArray,
        publicKeyEncoded: ByteArray,
        builtinTrustedFingerprints: Set<String> = emptySet(),
        userPinnedFingerprints: Set<String> = emptySet()
    ): SignatureVerificationReport {
        val keyFp = Sha256Util.colonHex(Sha256Util.digestBytes(publicKeyEncoded))
        return try {
            val pubKey: PublicKey = KeyFactory.getInstance("Ed25519", bcProvider)
                .generatePublic(X509EncodedKeySpec(publicKeyEncoded))
            val rawSig = Base64.getDecoder().decode(String(signatureBase64Bytes).trim())
            val sig = Signature.getInstance("Ed25519", bcProvider)
            sig.initVerify(pubKey)
            sig.update(rawManifestBytes)
            val ok = sig.verify(rawSig)
            if (!ok) {
                SignatureVerificationReport(
                    signatureValid = false,
                    publisherKeySha256 = keyFp,
                    trustLevel = PublisherTrustLevel.INVALID_SIGNATURE,
                    error = "Ed25519 signature verification failed."
                )
            } else {
                val level = when {
                    keyFp in builtinTrustedFingerprints -> PublisherTrustLevel.TRUSTED_BUILTIN
                    keyFp in userPinnedFingerprints -> PublisherTrustLevel.TRUSTED_USER_PINNED
                    else -> PublisherTrustLevel.UNTRUSTED_VALID_SIG
                }
                SignatureVerificationReport(
                    signatureValid = true,
                    publisherKeySha256 = keyFp,
                    trustLevel = level
                )
            }
        } catch (e: Exception) {
            SignatureVerificationReport(
                signatureValid = false,
                publisherKeySha256 = keyFp,
                trustLevel = PublisherTrustLevel.INVALID_SIGNATURE,
                error = "${e.javaClass.simpleName}: ${e.message}"
            )
        }
    }
}
