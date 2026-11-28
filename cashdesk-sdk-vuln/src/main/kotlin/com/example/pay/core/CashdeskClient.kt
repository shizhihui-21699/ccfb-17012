package com.example.pay.core

import com.example.pay.crypto.computeSignature
import com.example.pay.internalapi.InternalTestHooks
import com.example.pay.internalapi.SignGate

/**
 * 收银台入口 —— 这是合同承诺给商户的正式公开 API,加固前后签名都不能变。
 */
class CashdeskClient(
    private val merchantId: String,
    private val appKey: String,
) {

    fun pay(request: PaymentRequest): PaymentResult {
        SignGate.check(request)?.let { return it }
        return PaymentResult(
            accepted = true,
            transactionId = "TXN-${request.orderId}-${computeSignature(request.orderId, appKey).take(8)}",
        )
    }

    fun query(orderId: String): PaymentResult =
        PaymentResult(accepted = true, transactionId = "Q-$orderId", reason = "ok")

    companion object {
        const val SDK_VERSION: String = "1.0.0-vuln"

        @JvmStatic
        fun version(): String = SDK_VERSION
    }
}

/**
 * 暴露给 Java 调用方的静态门面,公开 API。
 */
object Cashdesk {

    @JvmStatic
    fun create(merchantId: String, appKey: String): CashdeskClient =
        CashdeskClient(merchantId, appKey)

    /**
     * 这个对象方法仅加了 @JvmSynthetic:Kotlin 侧正常可见,Java 源码无法编译期引用,
     * 但反射仍可调到 —— 属于"降低了被误碰概率,但不是真正不可达"的中间态,
     * 审计时应与真正收紧访问标志的方案区分评级。
     */
    @JvmSynthetic
    fun diagnosticInfo(): Map<String, String> = mapOf(
        "sdk" to "cashdesk",
        "version" to CashdeskClient.SDK_VERSION,
        "gate" to SignGate.javaClass.name,
    )
}

/** 仅供测试代码使用的工厂,本意不该进发布产物。 */
internal fun buildTestHooks(): InternalTestHooks = InternalTestHooks()
