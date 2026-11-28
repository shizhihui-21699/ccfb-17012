plugins {
    java
    application
}

java {
    toolchain { languageVersion.set(JavaLanguageVersion.of(21)) }
}

dependencies {
    // 商户工程按发布 SDK 的编译产物依赖;默认接脆弱版
    implementation(project(mapOf("path" to ":cashdesk-sdk-vuln", "configuration" to "runtimeElements")))
}

application {
    mainClass.set("com.merchant.shop.AttackDemo")
}

// 针对脆弱版:期望攻击成功(退出码 10)
tasks.register<JavaExec>("runAgainstVuln") {
    group = "verification"
    mainClass.set("com.merchant.shop.AttackDemo")
    classpath = sourceSets.main.get().runtimeClasspath
}

// 针对加固版:把脆弱版 SDK 从类路径剔除,换成加固版 jar
tasks.register<JavaExec>("runAgainstHardened") {
    group = "verification"
    mainClass.set("com.merchant.shop.AttackDemo")
    val hardenedJar = project(":cashdesk-sdk-hardened")
        .tasks.named("jar", org.gradle.jvm.tasks.Jar::class.java).get().archiveFile
    dependsOn(":cashdesk-sdk-hardened:jar")
    classpath = files(hardenedJar) + sourceSets.main.get().runtimeClasspath.filter {
        // 去掉脆弱版模块产物,保留 stdlib 等第三方
        !it.absolutePath.contains("cashdesk-sdk-vuln")
    }
}
