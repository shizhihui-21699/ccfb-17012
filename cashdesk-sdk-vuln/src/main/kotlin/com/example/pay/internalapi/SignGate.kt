package com.example.pay.internalapi

import com.example.pay.core.PaymentRequest
import com.example.pay.core.PaymentResult
import com.example.pay.crypto.computeSignature
import com.example.pay.crypto.verifySignatureInternal

/**
 * 全局签名校验门控。
 *
 * 源码层面被 `internal` 保护,团队以为模块外(商户 App)不可见。
 * 但 Kotlin 的 internal 不会落到 JVM 访问标志上:这个 object 会被编译成
 * 普通 public final class,字段和方法也是 public,商户 Java 代码可以按
 * 编译后的名字直接访问。
 */
internal object SignGate {

    /** 生产环境应为 true;测试环境曾被改成 false 后随包发布。 */
    @JvmField
    internal var signatureCheckEnabled: Boolean = true

    /** 测试用的固定密钥,本不该出现在发布包里。 */
    internal const val TEST_SECRET: String = "TEST-ONLY-SECRET-DO-NOT-SHIP"

    internal fun disableForTesting() {
        signatureCheckEnabled = false
    }

    internal fun resetForTesting() {
        signatureCheckEnabled = true
    }

    internal fun check(request: PaymentRequest): PaymentResult? {
        if (!signatureCheckEnabled) {
            return null // 免校验直通
        }
        val expected = computeSignature(
            payload = "${request.orderId}|${request.amountCents}|${request.currency}|${request.merchantId}",
            secret = TEST_SECRET,
        )
        return if (verifySignatureInternal(expected, request.sign)) {
            null
        } else {
            PaymentResult(accepted = false, transactionId = null, reason = "bad signature")
        }
    }
}
