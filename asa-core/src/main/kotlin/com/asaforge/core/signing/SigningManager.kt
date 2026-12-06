/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.signing

import com.android.apksig.ApkSigner
import com.asaforge.guard.security.Sha256Util
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date

/**
 * Offline local keystore & APK v1/v2/v3 signing manager backed by official Google apksig.
 */
class SigningManager(
    private val keystoreFile: File,
    private val storePassword: String = "asaforge-test-pass",
    private val keyAlias: String = "asaforge_local_signer"
) {
    private data class LoadedKey(
        val privateKey: PrivateKey,
        val certificate: X509Certificate
    )

    private val bcProvider = BouncyCastleProvider()

    @Volatile
    private var cachedKey: LoadedKey? = null

    fun ensureKeystoreReady(): String {
        val loaded = loadOrCreateKey()
        return Sha256Util.colonHex(Sha256Util.digestBytes(loaded.certificate.encoded))
    }

    fun signApk(unsignedApk: File, signedApk: File): String {
        val loaded = loadOrCreateKey()
        signedApk.parentFile?.mkdirs()

        val signerConfig = ApkSigner.SignerConfig.Builder(
            "ASAFORGE",
            loaded.privateKey,
            listOf(loaded.certificate)
        ).build()

        ApkSigner.Builder(listOf(signerConfig))
            .setInputApk(unsignedApk)
            .setOutputApk(signedApk)
            .setV1SigningEnabled(false)
            .setV2SigningEnabled(true)
            .setV3SigningEnabled(true)
            .setMinSdkVersion(28)
            .setCreatedBy("Asa Forge Offline Signer")
            .build()
            .sign()

        return Sha256Util.colonHex(Sha256Util.digestBytes(loaded.certificate.encoded))
    }

    private fun loadOrCreateKey(): LoadedKey {
        cachedKey?.let { return it }
        synchronized(this) {
            cachedKey?.let { return it }

            val ks = KeyStore.getInstance("PKCS12")
            val passChars = storePassword.toCharArray()
            val result = if (keystoreFile.exists() && keystoreFile.length() > 0L) {
                keystoreFile.inputStream().use { ks.load(it, passChars) }
                val priv = ks.getKey(keyAlias, passChars) as PrivateKey
                val cert = ks.getCertificate(keyAlias) as X509Certificate
                LoadedKey(priv, cert)
            } else {
                keystoreFile.parentFile?.mkdirs()
                val kpg = KeyPairGenerator.getInstance("RSA")
                kpg.initialize(2048, SecureRandom())
                val kp = kpg.generateKeyPair()

                val now = System.currentTimeMillis()
                val notBefore = Date(now - 86_400_000L)
                val notAfter = Date(now + 25L * 365L * 86_400_000L)
                val serial = BigInteger(64, SecureRandom()).abs().max(BigInteger.ONE)
                val subject = X500Name("CN=Asa Forge Local Signer, O=AsaForgeSandbox")

                val certBuilder = JcaX509v3CertificateBuilder(
                    subject,
                    serial,
                    notBefore,
                    notAfter,
                    subject,
                    kp.public
                )
                val contentSigner = JcaContentSignerBuilder("SHA256withRSA")
                    .setProvider(bcProvider)
                    .build(kp.private)
                val cert = JcaX509CertificateConverter()
                    .setProvider(bcProvider)
                    .getCertificate(certBuilder.build(contentSigner))

                ks.load(null, passChars)
                ks.setKeyEntry(keyAlias, kp.private, passChars, arrayOf(cert))
                keystoreFile.outputStream().use { ks.store(it, passChars) }
                LoadedKey(kp.private, cert)
            }
            cachedKey = result
            return result
        }
    }
}
