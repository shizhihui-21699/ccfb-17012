# ============================================================================
# 收银 SDK 的 R8/ProGuard 规则
#
# 目标:在严格保留对外公开 API(Java 调用方二进制兼容)的前提下,
#       让所有内部实现类被重命名、访问标志收紧、无用测试代码裁剪。
# ============================================================================

# ---- 1. 公开 API 基线:这些类的全部成员都是发布合同,原样保留 ----
# 全成员保留才能同时覆盖:object 的 INSTANCE 字段、伴生 Companion 字段、
# data class 的 copy()/componentN()、const 字段与 @JvmStatic 静态方法。
# Java 调用方可能直接引用其中任意一个,缺失或改名即二进制破坏。
-keep public final class com.example.pay.core.CashdeskClient {
    *;
}
-keep public final class com.example.pay.core.CashdeskClient$Companion {
    *;
}
-keep public final class com.example.pay.core.Cashdesk {
    *;
}
-keep public final class com.example.pay.core.PaymentRequest {
    *;
}
-keep public final class com.example.pay.core.PaymentResult {
    *;
}

# ---- 2. 保留 Kotlin 元数据与内部协程/泛型签名(避免反射型调用崩溃)----
-keepattributes RuntimeVisibleAnnotations,RuntimeVisibleParameterAnnotations,
                Signature,InnerClasses,EnclosingMethod,Exceptions
-keep class kotlin.Metadata { *; }

# ---- 3. 安全收口:允许 R8 改写访问标志并激进重命名/内联 ----
# allowaccessmodification 是把 internal/private 实现真正收紧的关键开关
-allowaccessmodification
-repackageclasses 'com.example.pay.internal'
# 合并接口与实现,缩小可达面
-mergeinterfacesaggressively

# ---- 4. 明确不保留任何测试/门控/密钥类(让它们可被裁剪或重命名)----
# 不写 -keep com.example.pay.internalapi.**
# 不写 -keep com.example.pay.crypto.**
# 这样 SignGate / SignatureVerifier / 任何 *TestHooks / *Secrets
# 都会被重命名为无意义短名,且访问标志可被降级为包级私有。
# (不使用 -assumenosideeffects,避免误删带真实副作用的逻辑或误伤 Object 方法)

# ---- 5. 通用 Kotlin 兜底规则 ----
-dontwarn kotlin.**
