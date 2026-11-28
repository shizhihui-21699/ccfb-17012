package com.example.pay.core

/**
 * 商户发起一笔支付时传入的请求体。这是正常对外公开 API 的一部分。
 */
data class PaymentRequest(
    val orderId: String,
    val amountCents: Long,
    val currency: String,
    val merchantId: String,
    val sign: String,
)
