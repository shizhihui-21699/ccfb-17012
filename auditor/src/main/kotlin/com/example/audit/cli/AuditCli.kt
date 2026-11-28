package com.example.audit.cli

import com.example.audit.engine.Auditor
import com.example.audit.model.Severity
import com.example.audit.report.ConsoleReporter
import com.example.audit.report.HtmlReporter
import com.example.audit.report.JsonReporter
import java.io.File
import kotlin.system.exitProcess

/**
 * 用法:
 *   audit <jar或classes目录> [--html out.html] [--json out.json]
 *                            [--fail-on CRITICAL] [--public-api-prefix com.example.pay.core]
 *
 * 退出码:0 表示未达到 --fail-on 阈值;非 0 用于 CI 门禁。
 */
fun main(args: Array<String>) {
    if (args.isEmpty() || args.contains("--help")) {
        printUsage()
        exitProcess(if (args.contains("--help")) 0 else 2)
    }

    val target = File(args.first())
    require(target.exists()) { "目标不存在: ${target.absolutePath}" }

    var htmlOut: String? = null
    var jsonOut: String? = null
    var failOn: Severity = Severity.CRITICAL
    val prefixes = mutableListOf<String>()

    var i = 1
    while (i < args.size) {
        when (args[i]) {
            "--html" -> htmlOut = args[++i]
            "--json" -> jsonOut = args[++i]
            "--fail-on" -> failOn = Severity.valueOf(args[++i].uppercase())
            "--public-api-prefix" -> prefixes += args[++i]
            else -> error("未知参数: ${args[i]}")
        }
        i++
    }

    val report = Auditor(publicApiPrefixes = prefixes).audit(target)
    println(ConsoleReporter.render(report))

    jsonOut?.let {
        File(it).writeText(JsonReporter.render(report))
        println("JSON 报告已写入: $it")
    }
    htmlOut?.let {
        File(it).writeText(HtmlReporter.render(report))
        println("HTML 报告已写入: $it")
    }

    val triggered = report.findings.any { it.severity.rank >= failOn.rank }
    if (triggered) {
        println("门禁失败:存在 ${failOn.label} 及以上评级的发现")
        exitProcess(1)
    }
    exitProcess(0)
}

private fun printUsage() {
    println(
        """
        Kotlin 二进制可见性审计工具
        用法: audit <jar|classes-dir> [选项]
        选项:
          --html <file>                 输出 HTML 报告
          --json <file>                 输出 JSON 报告
          --fail-on <SEVERITY>          达到该评级(含)则退出码非 0,默认 CRITICAL
          --public-api-prefix <prefix>  公开 API 包前缀,可重复
          --help                        显示帮助
        """.trimIndent(),
    )
}
