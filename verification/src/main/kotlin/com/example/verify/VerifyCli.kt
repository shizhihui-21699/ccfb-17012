package com.example.verify

import com.example.audit.engine.Auditor
import com.example.audit.model.Severity
import java.io.File
import kotlin.system.exitProcess

/**
 * 验证流水线:
 *   verify <sdk.jar> <proguard.pro> <workDir> <reportDir> <lib.jar>...
 *
 * 步骤:
 *   1) R8 以 ClassFile 模式混淆 SDK(JDK 平台类由 R8Runner 自动加入)
 *   2) 审计器分别扫描混淆前/后,对比发现项
 *   3) 公开 API 二进制兼容性比对
 *   4) 运行时加载混淆 jar,验证公开 API 可用 + 攻击面不可达
 */
fun main(args: Array<String>) {
    if (args.size < 4) {
        println("用法: verify <sdk.jar> <proguard.pro> <workDir> <reportDir> <lib.jar>...")
        exitProcess(2)
    }
    val sdkJarPath = args[0]
    val proguardPath = args[1]
    val workDirPath = args[2]
    val reportDirPath = args[3]
    val libraryPaths = args.drop(4)
    val sdkJar = File(sdkJarPath).toPath()
    val proguard = File(proguardPath).toPath()
    val workDir = File(workDirPath).also { it.mkdirs() }
    val reportDir = File(reportDirPath).also { it.mkdirs() }

    val failures = mutableListOf<String>()
    fun section(title: String) = println("\n" + "=".repeat(80) + "\n$title\n" + "=".repeat(80))

    // ---- 1. R8 混淆 ----
    section("步骤 1/4:R8 混淆(ClassFile 模式)")
    val obfuscatedJar = workDir.toPath().resolve("sdk-obfuscated.jar")
    val mapping = workDir.toPath().resolve("mapping.txt")
    runCatching {
        R8Runner().run(
            sdkJar,
            libraryPaths.map { File(it).toPath() },
            proguard, obfuscatedJar, mapping,
        )
        println("混淆产物: $obfuscatedJar")
        println("映射文件: $mapping")
    }.onFailure {
        println("R8 失败: ${it.message}")
        exitProcess(1)
    }

    // ---- 2. 混淆前后审计对比 ----
    section("步骤 2/4:审计发现项对比")
    val auditor = Auditor()
    val before = auditor.audit(sdkJar.toFile())
    val after = auditor.audit(obfuscatedJar.toFile())
    println("混淆前: 类=${before.classesScanned} 成员=${before.membersScanned} " +
        "C=${before.criticalCount} H=${before.highCount} M=${before.mediumCount} L=${before.lowCount}")
    println("混淆后: 类=${after.classesScanned} 成员=${after.membersScanned} " +
        "C=${after.criticalCount} H=${after.highCount} M=${after.mediumCount} L=${after.lowCount}")

    File(reportDir, "audit-after-r8.json").writeText(
        com.example.audit.report.JsonReporter.render(after),
    )
    if (after.criticalCount > 0) {
        failures += "混淆后仍存在 ${after.criticalCount} 个 CRITICAL 发现"
    }

    // ---- 3. 公开 API 兼容性 ----
    section("步骤 3/4:公开 API 二进制兼容性")
    val publicApiClasses = setOf(
        "com.example.pay.core.CashdeskClient",
        "com.example.pay.core.CashdeskClient\$Companion",
        "com.example.pay.core.Cashdesk",
        "com.example.pay.core.PaymentRequest",
        "com.example.pay.core.PaymentResult",
    )
    val compat = ApiCompatibilityChecker().compare(
        sdkJar.toFile(), obfuscatedJar.toFile(), publicApiClasses,
    )
    println("基线公开符号 ${compat.baselineCount} 个,候选公开符号 ${compat.candidateCount} 个")
    if (compat.missing.isNotEmpty()) {
        failures += "缺失 ${compat.missing.size} 个公开符号"
        compat.missing.take(10).forEach { println("  缺失: ${it.key}") }
    }
    if (compat.descriptorChanged.isNotEmpty()) {
        failures += "${compat.descriptorChanged.size} 个公开符号签名变更"
        compat.descriptorChanged.take(10).forEach { (b, c) ->
            println("  签名变更: ${b.key} -> ${c.descriptor}")
        }
    }
    if (compat.compatible) println("✓ 公开 API 完全兼容,Java 调用方无需改动")

    // ---- 4. 运行时可达性 ----
    section("步骤 4/4:运行时可达性验证")
    val runtime = RuntimeReachabilityVerifier().verify(obfuscatedJar.toFile())
    println("-- 公开合同 API(应全部通过)--")
    runtime.publicApiChecks.forEach { c ->
        println("  [${if (c.passed) "PASS" else "FAIL"}] ${c.name} (${c.detail})")
    }
    println("-- 攻击面(应全部阻断)--")
    runtime.attackChecks.forEach { c ->
        println("  [${if (c.passed) "BLOCKED" else "OPEN"}] ${c.name} (${c.detail})")
    }
    if (!runtime.allPassed) failures += "运行时验证存在未通过项"

    // ---- 总结 ----
    section("验证结论")
    if (failures.isEmpty()) {
        println("✓ 全部通过:公开 API 兼容,且内部攻击面已收口")
        exitProcess(0)
    } else {
        println("✗ 存在 ${failures.size} 类问题:")
        failures.forEach { println("  - $it") }
        exitProcess(1)
    }
}
