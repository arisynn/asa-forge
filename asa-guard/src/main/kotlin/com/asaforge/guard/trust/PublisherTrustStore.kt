/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.guard.trust

import java.io.File
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.spec.PKCS8EncodedKeySpec
import org.bouncycastle.jce.provider.BouncyCastleProvider

/**
 * Publisher Trust Store — strictly ORTHOGONAL from TargetAuthorizationPolicy.
 * Pinning or trusting a publisher NEVER grants write/patch authorization to non-authorized targets.
 */
class PublisherTrustStore(private val pinnedKeysFile: File) {
    companion object {
        const val OFFICIAL_ASAFORGE_PUBLISHER_FP =
            "14:5D:BF:91:04:E7:DB:7E:BE:30:3A:32:D3:3C:0C:83:34:76:41:FE:5D:AF:77:77:51:CF:34:AD:7D:83:7C:56"

        val BUILTIN_TRUSTED_FINGERPRINTS: Set<String> = setOf(
            OFFICIAL_ASAFORGE_PUBLISHER_FP
        )

        private val bcProvider = BouncyCastleProvider()

        fun loadEd25519PrivateKey(pkcs8DerBytes: ByteArray): PrivateKey {
            return KeyFactory.getInstance("Ed25519", bcProvider)
                .generatePrivate(PKCS8EncodedKeySpec(pkcs8DerBytes))
        }
    }

    fun getBuiltinFingerprints(): Set<String> = BUILTIN_TRUSTED_FINGERPRINTS

    fun getUserPinnedFingerprints(): Set<String> {
        if (!pinnedKeysFile.exists()) return emptySet()
        return pinnedKeysFile.readLines()
            .map { it.trim().uppercase() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toSet()
    }

    fun pinPublisherFingerprint(fingerprintSha256Colon: String) {
        val normalized = fingerprintSha256Colon.trim().uppercase()
        require(normalized.matches(Regex("^([0-9A-F]{2}:){31}[0-9A-F]{2}$"))) {
            "Invalid SHA-256 fingerprint format: $fingerprintSha256Colon"
        }
        val current = getUserPinnedFingerprints().toMutableSet()
        current.add(normalized)
        pinnedKeysFile.parentFile?.mkdirs()
        pinnedKeysFile.writeText(current.sorted().joinToString("\n") + "\n")
    }

    fun unpinPublisherFingerprint(fingerprintSha256Colon: String) {
        val normalized = fingerprintSha256Colon.trim().uppercase()
        val current = getUserPinnedFingerprints().toMutableSet()
        if (current.remove(normalized)) {
            pinnedKeysFile.parentFile?.mkdirs()
            pinnedKeysFile.writeText(current.sorted().joinToString("\n") + "\n")
        }
    }
}
