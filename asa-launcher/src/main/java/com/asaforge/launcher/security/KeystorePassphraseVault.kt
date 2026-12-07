/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.launcher.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object KeystorePassphraseVault {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val WRAP_KEY_ALIAS = "asaforge_keystore_wrap_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    data class VaultResult(val passphrase: String, val hardwareWrapped: Boolean)

    @Volatile
    internal var testWrapKeyOverride: SecretKey? = null

    fun loadOrCreatePassphrase(passphraseFile: File): VaultResult {
        val secretKey = testWrapKeyOverride ?: getOrCreateWrapKey()
        if (passphraseFile.exists() && passphraseFile.length() > 12L) {
            val raw = passphraseFile.readBytes()
            val iv = raw.copyOfRange(0, 12)
            val cipherText = raw.copyOfRange(12, raw.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            return VaultResult(String(cipher.doFinal(cipherText), StandardCharsets.UTF_8), true)
        }

        val randomBytes = ByteArray(32)
        SecureRandom().nextBytes(randomBytes)
        val passphrase = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes)

        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        val iv = cipher.iv
        require(iv.size == 12) { "Expected 12-byte GCM IV" }
        val encrypted = cipher.doFinal(passphrase.toByteArray(StandardCharsets.UTF_8))

        passphraseFile.parentFile?.mkdirs()
        passphraseFile.outputStream().use { out ->
            out.write(iv)
            out.write(encrypted)
        }
        passphraseFile.setReadable(false, false)
        passphraseFile.setReadable(true, true)
        passphraseFile.setWritable(false, false)
        passphraseFile.setWritable(true, true)
        return VaultResult(passphrase, true)
    }

    private fun getOrCreateWrapKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(WRAP_KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            WRAP_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }
}
