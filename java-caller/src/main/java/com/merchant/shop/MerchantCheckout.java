package com.merchant.shop;

import com.example.pay.core.Cashdesk;
import com.example.pay.core.CashdeskClient;
import com.example.pay.core.PaymentRequest;
import com.example.pay.core.PaymentResult;

/**
 * 商户的正常收银代码 —— 只使用合同公开 API。
 * 加固与混淆之后,这条路径必须仍然编译通过、行为不变。
 */
public class MerchantCheckout {

    private final CashdeskClient client;

    public MerchantCheckout(String merchantId, String appKey) {
        this.client = Cashdesk.create(merchantId, appKey);
    }

    public PaymentResult checkout(String orderId, long amountCents, String currency, String sign) {
        PaymentRequest request = new PaymentRequest(
                orderId, amountCents, currency, client == null ? "" : "m-001", sign);
        return client.pay(request);
    }

    public String sdkVersion() {
        return CashdeskClient.version();
    }
}
