package com.example.pay.core

/**
 * 商户发起一笔支付时传入的请求体。公开 API,与脆弱版逐字段一致(二进制兼容)。
 */
data class PaymentRequest(
    val orderId: String,
    val amountCents: Long,
    val currency: String,
    val merchantId: String,
    val sign: String,
)
