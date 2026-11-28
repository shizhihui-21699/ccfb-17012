package com.example.pay.internalapi

import com.example.pay.core.PaymentRequest
import com.example.pay.core.PaymentResult
import com.example.pay.crypto.SignatureVerifier

/**
 * 加固后的签名校验门控。
 *
 * 与脆弱版的本质区别:
 *  1. 没有运行时可变开关 —— 不存在可以被外部 putstatic 关闭的静态布尔字段。
 *  2. 整个 object 是 private 实现细节(文件私有 + 不对外暴露类名),
 *     发布前再由 R8 allowaccessmodification 收紧访问标志并重命名。
 *  3. 测试免校验通道从发布源码中物理移除,改为独立的 test 源码集,不进发布产物。
 *  4. 密钥不硬编码,由 [com.example.pay.core.CashdeskClient] 构造时注入。
 */
internal object SignGate {

    /**
     * 始终执行校验。需要测试旁路时,通过测试源码集注入 fake verifier,
     * 而不是在生产类里留开关。
     */
    fun check(request: PaymentRequest, secret: String): PaymentResult? {
        val valid = SignatureVerifier.verify(request, secret)
        return if (valid) {
            null
        } else {
            PaymentResult(accepted = false, transactionId = null, reason = "bad signature")
        }
    }
}
