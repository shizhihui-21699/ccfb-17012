package com.example.audit.model

/**
 * 泄漏模式分类。每一类对应一种"源码不可见 / 受限,但字节码层可调用"的已知编译器产物形态。
 */
enum class FindingKind(val title: String) {
    INTERNAL_TO_PUBLIC("internal 声明在字节码层为 public(名称改写不构成访问控制)"),
    SYNTHETIC_DEFAULT_ACCESSOR("默认参数生成的 \$default 合成方法可被外部调用"),
    PUBLISHED_API_PROMOTION("@PublishedApi 把 internal 提升为字节码 public"),
    COMPANION_CONSTANT_LEAK("伴生对象/object 的 const 在宿主类生成 public static 字段"),
    JVM_SYNTHETIC_ONLY("@JvmSynthetic 仅对 Java 源码编译期隐藏,反射仍可达"),
    PACKAGE_PRIVATE_ESCAPE("private 顶层声明的合成方法退化为包级私有,可被同包名类调用"),
    PUBLIC_CLASS_IN_INTERNAL_PACKAGE("公开类承载测试/调试/门控等敏感语义但无访问控制"),
    MUTABLE_SENSITIVE_STATE("可变静态字段承载安全开关,外部可直接改写"),
    REFLECTION_REACHABLE_PRIVATE("private 成员虽不可直接调用,但无 SecurityManager 时反射可触达"),
    UNKNOWN_METADATA("类缺少 Kotlin 元数据,无法核对源码可见性(可能是手写 JVM 类)"),
}
