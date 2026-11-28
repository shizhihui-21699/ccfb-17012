package com.example.pay.crypto

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 顶层私有函数 + 默认参数。
 *
 * Kotlin 源码里 `private` 看似模块外不可见,但带默认参数时编译器会生成一个
 * `hmacSha256$default(...)` 合成方法。对顶层私有函数,该合成方法的访问标志
 * 在不同编译器版本里可能是 private 也可能被提升为 public static —— 审计工具
 * 需要以字节码实际标志为准报告,而不是凭源码可见性想当然。
 */
private fun hmacSha256(
    payload: String,
    secret: String = SignGateSecrets.DEFAULT_SECRET,
): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    return mac.doFinal(payload.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
}

@PublishedApi
internal fun sha256Hex(payload: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(payload.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
}

/** 给内部模块用的签名计算,internal 编译后公开。 */
internal fun computeSignature(payload: String, secret: String): String =
    hmacSha256(payload, secret)

/** 内部签名比对,带默认参数 -> 同样产生 $default 合成方法。 */
internal fun verifySignatureInternal(expected: String, actual: String, mode: String = "HmacSHA256"): Boolean {
    if (mode != "HmacSHA256") return false
    if (expected.length != actual.length) return false
    var diff = 0
    for (i in expected.indices) diff = diff or (expected[i].code xor actual[i].code)
    return diff == 0
}

/**
 * inline + @PublishedApi 是另一个典型泄漏面:为了让 inline 函数体内联到调用方,
 * 被它引用的 internal 声明必须在字节码层变成 public。
 */
@PublishedApi
internal object SignGateSecrets {
    @PublishedApi
    internal const val DEFAULT_SECRET: String = "PUBLISHED-API-SECRET"

    @PublishedApi
    internal fun rotate(seed: Int): String = "$DEFAULT_SECRET:$seed"
}

inline fun signedFingerprint(payload: String, seed: Int): String {
    // 引用 @PublishedApi internal 成员 —— 这些成员因此被提升为字节码 public
    return sha256Hex(payload + SignGateSecrets.rotate(seed))
}
