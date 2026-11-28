plugins {
    kotlin("jvm")
    application
}

kotlin {
    jvmToolchain(21)
}

dependencies {
    implementation("org.ow2.asm:asm:9.7.1")
    implementation("org.ow2.asm:asm-tree:9.7.1")
    implementation("org.jetbrains.kotlinx:kotlinx-metadata-jvm:0.9.0")
    implementation("org.json:json:20240303")
    // kotlinx-metadata 0.9.0 的 file-facade 类在新版 Kotlin 编译器下无法作为 Kotlin
    // 符号导入,但其 Java 静态 API 完全可用 -> 元数据解析放在 Java bridge 里。
    testImplementation(kotlin("test"))
    testImplementation(project(":cashdesk-sdk-vuln"))
}

application {
    mainClass.set("com.example.audit.cli.AuditCliKt")
}

tasks.test {
    useJUnitPlatform()
    // 把脆弱版 SDK 的编译类目录作为审计夹具传给测试
    val vulnClasses = project(":cashdesk-sdk-vuln")
        .layout.buildDirectory.dir("classes/kotlin/main")
    dependsOn(":cashdesk-sdk-vuln:compileKotlin")
    systemProperty("sdk.classes.dir", vulnClasses.get().asFile.absolutePath)
}
