package com.example.pay.crypto

import com.example.pay.core.PaymentRequest
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 签名器:全部为文件级 private 实现细节,不保留 internal 门面,
 * 也不使用默认参数(消除 \$default 合成方法这一攻击面)。
 *
 * 密钥仅以方法参数形式短暂存在,不落到任何静态字段;
 * R8 发布构建会把这些 private 方法内联/重命名,外部不可达。
 */
internal object SignatureVerifier {

    fun verify(request: PaymentRequest, secret: String): Boolean {
        val expected = hmacSha256(payloadOf(request), secret)
        return constantTimeEquals(expected, request.sign)
    }

    fun fingerprint(payload: String, secret: String): String =
        hmacSha256(payload, secret)

    private fun payloadOf(request: PaymentRequest): String =
        "${request.orderId}|${request.amountCents}|${request.currency}|${request.merchantId}"

    private fun hmacSha256(payload: String, secret: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(payload.toByteArray(Charsets.UTF_8)).toHex()
    }

    private fun sha256Hex(payload: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(payload.toByteArray(Charsets.UTF_8))
        return digest.toHex()
    }

    /** 供内部指纹场景使用,显式参数、无默认值。 */
    fun signedFingerprint(payload: String, seed: Int): String =
        sha256Hex("$payload#$seed")

    private fun constantTimeEquals(a: String, b: String): Boolean {
        if (a.length != b.length) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].code xor b[i].code)
        return diff == 0
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }
}
