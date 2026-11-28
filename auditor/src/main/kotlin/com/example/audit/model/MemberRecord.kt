package com.example.audit.model

/**
 * 一个 class 成员(方法/字段/构造器)或类本身的统一记录,
 * 同时携带 ASM 看到的字节码事实与 Kotlin 元数据看到的源码事实。
 */
data class MemberRecord(
    val ownerClass: String,
    val memberName: String,
    val descriptor: String,
    val kind: MemberKind,
    val jvmAccess: JvmAccess,
    val jvmFlags: List<String>,
    val kotlinVisibility: KotlinVisibility,
    val kotlinName: String?,
    val isSynthetic: Boolean,
    val isDeprecated: Boolean,
    val annotations: List<String>,
) {
    val jvmClassName: String get() = ownerClass.replace('/', '.')
    val displayName: String get() = kotlinName ?: memberName
}

enum class MemberKind { CLASS, METHOD, FIELD, CONSTRUCTOR }
