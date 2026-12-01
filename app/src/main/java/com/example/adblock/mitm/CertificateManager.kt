package com.example.adblock.mitm

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.ConcurrentHashMap

/**
 * HTTPS MITM 证书管理。
 * - 首次运行生成自签根 CA(存储于应用私有目录)
 * - 按需为每个主机名生成叶子证书(SAN=主机名),由根 CA 签名
 *
 * 说明:根 CA 私钥存储于应用私有沙箱内;生产环境应进一步改用 Android Keystore 保护。
 */
class CertificateManager(private val filesDir: File) {

    data class LeafCert(val privateKey: PrivateKey, val certificate: X509Certificate)

    private val caKeyStore = File(filesDir, "ca.p12")
    private val caPassword = "adblock-ca-password".toCharArray()
    private val leafCache = ConcurrentHashMap<String, LeafCert>()

    @Volatile private var caPrivateKey: PrivateKey? = null
    @Volatile private var caCertificate: X509Certificate? = null

    /** 获取或创建根 CA */
    @Synchronized
    fun getOrCreateCa(): Pair<PrivateKey, X509Certificate> {
        caPrivateKey?.let { pk -> caCertificate?.let { c -> return Pair(pk, c) } }
        if (caKeyStore.exists()) loadCa() else createCa()
        return Pair(caPrivateKey!!, caCertificate!!)
    }

    /** 获取指定主机名的叶子证书(带缓存) */
    @Synchronized
    fun getLeafCert(hostname: String): LeafCert {
        leafCache[hostname]?.let { return it }
        val (caKey, caCert) = getOrCreateCa()
        val keyPair = generateKeyPair()
        val cert = buildLeafCert(hostname, keyPair, caKey, caCert)
        return LeafCert(keyPair.private, cert).also { leafCache[hostname] = it }
    }

    /** 导出根 CA 证书文件(供用户安装信任) */
    fun exportCaCert(): File {
        val cert = getOrCreateCa().second
        val out = File(filesDir, "ca.crt")
        FileOutputStream(out).use { it.write(cert.encoded) }
        return out
    }

    // ---- 内部实现 ----

    private fun createCa() {
        val keyPair = generateKeyPair()
        val now = System.currentTimeMillis()
        val name = X500Name("CN=AdBlock Root CA")
        val serial = BigInteger(64, SecureRandom())
        val builder = JcaX509v3CertificateBuilder(
            name, serial,
            Date(now - 3600_000L), Date(now + 10L * 365 * 24 * 3600 * 1000),
            name, keyPair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign),
        )
        val signer = JcaContentSignerBuilder("SHA256WithRSA").build(keyPair.private)
        val cert = JcaX509CertificateConverter().getCertificate(builder.build(signer))
        caPrivateKey = keyPair.private
        caCertificate = cert
        saveCa()
    }

    private fun saveCa() {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setKeyEntry("ca", caPrivateKey, caPassword, arrayOf(caCertificate))
        FileOutputStream(caKeyStore).use { ks.store(it, caPassword) }
    }

    private fun loadCa() {
        val ks = KeyStore.getInstance("PKCS12")
        FileInputStream(caKeyStore).use { ks.load(it, caPassword) }
        caPrivateKey = ks.getKey("ca", caPassword) as PrivateKey
        caCertificate = ks.getCertificate("ca") as X509Certificate
    }

    private fun buildLeafCert(
        hostname: String,
        keyPair: KeyPair,
        caKey: PrivateKey,
        caCert: X509Certificate,
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val subject = X500Name("CN=$hostname")
        val serial = BigInteger(64, SecureRandom())
        val builder = JcaX509v3CertificateBuilder(
            X500Name(caCert.subjectX500Principal.name), serial,
            Date(now - 3600_000L), Date(now + 365L * 24 * 3600 * 1000),
            subject, keyPair.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        builder.addExtension(
            Extension.keyUsage, true,
            KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment),
        )
        builder.addExtension(
            Extension.subjectAlternativeName, false,
            GeneralNames(GeneralName(GeneralName.dNSName, hostname)),
        )
        val signer = JcaContentSignerBuilder("SHA256WithRSA").build(caKey)
        return JcaX509CertificateConverter().getCertificate(builder.build(signer))
    }

    private fun generateKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("RSA")
        gen.initialize(2048)
        return gen.generateKeyPair()
    }
}
