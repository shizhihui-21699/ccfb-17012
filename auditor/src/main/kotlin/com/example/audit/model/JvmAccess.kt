package com.example.audit.model

/**
 * 字节码层(JVM 访问标志)的真实可达性。这是"外部代码实际能不能碰到"的事实来源。
 */
enum class JvmAccess(val label: String) {
    PUBLIC("public"),
    PROTECTED("protected"),
    PACKAGE_PRIVATE("package-private"),
    PRIVATE("private"),
    ;

    /** 外部 classpath 上的任意 Java/Kotlin 类是否可以用普通(非反射)方式引用。 */
    val directlyCallable: Boolean
        get() = this == PUBLIC || this == PROTECTED

    /** 是否仍可被同包名类直接引用(Java 分包攻击:在自己 jar 里放同名包)。 */
    val callableFromSamePackage: Boolean
        get() = this != PRIVATE
}
