package com.example.pay.core

import com.example.pay.crypto.SignatureVerifier
import com.example.pay.internalapi.SignGate

/**
 * 收银台入口 —— 与脆弱版完全相同的公开 API(类名、构造器、public 方法、伴生常量),
 * 保证已集成的商户代码无需修改、无需重新编译即可替换 SDK。
 */
class CashdeskClient(
    private val merchantId: String,
    private val appKey: String,
) {

    fun pay(request: PaymentRequest): PaymentResult {
        SignGate.check(request, appKey)?.let { return it }
        return PaymentResult(
            accepted = true,
            transactionId = "TXN-${request.orderId}-${SignatureVerifier.fingerprint(request.orderId, appKey).take(8)}",
        )
    }

    fun query(orderId: String): PaymentResult =
        PaymentResult(accepted = true, transactionId = "Q-$orderId", reason = "ok")

    companion object {
        const val SDK_VERSION: String = "1.0.0-hardened"

        @JvmStatic
        fun version(): String = SDK_VERSION
    }
}

/**
 * 暴露给 Java 调用方的静态门面,公开 API,签名与脆弱版一致。
 */
object Cashdesk {

    @JvmStatic
    fun create(merchantId: String, appKey: String): CashdeskClient =
        CashdeskClient(merchantId, appKey)

    /**
     * 加固前用 @JvmSynthetic 标注,给人"Java 看不到"的错觉。
     * 加固后:诊断信息不再泄露内部类名,且实现下沉为 private,
     * 仅保留无敏感内容的最小公开面。
     */
    fun diagnosticInfo(): Map<String, String> = mapOf(
        "sdk" to "cashdesk",
        "version" to CashdeskClient.SDK_VERSION,
    )
}
