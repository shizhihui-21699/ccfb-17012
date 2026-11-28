package com.example.audit.model

/** Kotlin 源码层可见性,取自 @Metadata 注解反序列化后的 Km* visibility。 */
enum class KotlinVisibility(val label: String) {
    PUBLIC("public"),
    PROTECTED("protected"),
    INTERNAL("internal"),
    PRIVATE("private"),
    PRIVATE_TO_THIS("private-to-this"),
    LOCAL("local"),
    UNKNOWN("<no-kotlin-metadata>"),
    ;
}
