package com.example.pay.internalapi

import com.example.pay.core.PaymentRequest
import com.example.pay.core.PaymentResult

/**
 * 测试用免校验通道。同样是 internal,编译后却是公开类。
 *
 * 商户侧 Java 只要知道编译后的类名 `com.example.pay.internalapi.InternalTestHooks`
 * 就能 new 出实例并调用 [bypassVerify],伪造任意订单。
 */
internal class InternalTestHooks {

    internal fun bypassVerify(request: PaymentRequest): PaymentResult {
        SignGate.disableForTesting()
        return PaymentResult(accepted = true, transactionId = "TEST-TXN-${request.orderId}")
    }

    /** 带默认参数的 internal 方法,还会额外生成 public 的 $default 合成方法。 */
    internal fun forceAccept(
        request: PaymentRequest,
        tag: String = "bypass",
        echoReason: String? = null,
    ): PaymentResult {
        SignGate.disableForTesting()
        return PaymentResult(accepted = true, transactionId = "FORCE-$tag-${request.orderId}", reason = echoReason)
    }
}
