package com.merchant.shop;

import com.example.pay.core.PaymentRequest;
import com.example.pay.core.PaymentResult;

/**
 * 端到端演示入口:在当前 classpath 的 SDK 上同时跑"正常收银"与"内部攻击",
 * 用退出码和打印结果区分脆弱版与加固版。
 */
public class AttackDemo {

    public static void main(String[] args) {
        System.out.println("==== 正常收银路径(公开 API,任何版本都必须可用)====");
        MerchantCheckout checkout = new MerchantCheckout("m-001", "demo-app-key");
        PaymentRequest req = new PaymentRequest("order-9001", 5000L, "CNY", "m-001", "whatever-sign");
        PaymentResult normal = checkout.checkout("order-9001", 5000L, "CNY", "whatever-sign");
        System.out.println("正常 pay 结果: accepted=" + normal.getAccepted()
                + " txn=" + normal.getTransactionId() + " reason=" + normal.getReason());
        System.out.println("SDK 版本: " + checkout.sdkVersion());

        System.out.println();
        System.out.println("==== 内部攻击路径(脆弱版成功 / 加固版应全部失败)====");
        int opened = 0;

        opened += attempt("关闭签名校验开关", InternalAbuse::disableSignatureGate);
        opened += attempt("读取测试密钥常量", InternalAbuse::readTestSecret);
        opened += attempt("调用免校验通道", () -> InternalAbuse.invokeBypass(req) != null);
        opened += attempt("调用 $default 合成方法", () -> InternalAbuse.invokeDefaultSynthetic(req) != null);

        System.out.println();
        if (opened > 0) {
            System.out.println("结论: 检测到 " + opened + " 条可利用的内部入口 —— 该 SDK 为脆弱版本");
            System.exit(10) ;
        } else {
            System.out.println("结论: 所有内部入口均不可达 —— 该 SDK 已加固");
            System.exit(0);
        }
    }

    private static int attempt(String label, ThrowingRunnable action) {
        try {
            Object result = action.run();
            boolean ok = result instanceof Boolean b ? b : result != null;
            if (ok) {
                System.out.println("[OPEN]     " + label + " -> 成功,值=" + result);
                return 1;
            }
            System.out.println("[BLOCKED]  " + label + " -> 不可用");
            return 0;
        } catch (Throwable t) {
            System.out.println("[BLOCKED]  " + label + " -> " + t.getClass().getSimpleName()
                    + ": " + t.getMessage());
            return 0;
        }
    }

    @FunctionalInterface
    interface ThrowingRunnable {
        Object run() throws Exception;
    }
}
