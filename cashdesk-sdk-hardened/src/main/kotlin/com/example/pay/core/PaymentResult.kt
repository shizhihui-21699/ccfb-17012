package com.example.pay.core

/**
 * 支付结果,公开 API,与脆弱版一致。
 */
data class PaymentResult(
    val accepted: Boolean,
    val transactionId: String?,
    val reason: String? = null,
)
