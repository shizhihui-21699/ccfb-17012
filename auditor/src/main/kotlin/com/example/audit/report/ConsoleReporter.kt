package com.example.audit.report

import com.example.audit.model.AuditReport
import com.example.audit.model.Finding
import com.example.audit.model.Severity

object ConsoleReporter {

    fun render(report: AuditReport): String = buildString {
        appendLine("=".repeat(88))
        appendLine("Kotlin 二进制可见性审计  target=${report.target}")
        appendLine("扫描类 ${report.classesScanned} 个,成员 ${report.membersScanned} 个,发现 ${report.findings.size} 项")
        appendLine(
            "评级分布: CRITICAL=${report.criticalCount} HIGH=${report.highCount} " +
                "MEDIUM=${report.mediumCount} LOW=${report.lowCount}",
        )
        appendLine("=".repeat(88))
        report.bySeverity().forEach { (severity, findings) ->
            findings.forEach { f -> appendFinding(severity, f) }
        }
    }

    private fun StringBuilder.appendFinding(severity: Severity, f: Finding) {
        appendLine("[${severity.label}] ${f.kind.title}")
        appendLine("  符号   : ${f.jvmClassName}.${f.member}${f.descriptor.takeIf { it.startsWith("(") } ?: ""}")
        appendLine("  可见性 : Kotlin=${f.kotlinVisibility.label}  JVM=${f.jvmAccess.label}")
        appendLine("  证据   : ${f.evidence}")
        appendLine("  攻击面 : ${f.attack}")
        appendLine("  整改   : ${f.remediation}")
        appendLine("-".repeat(88))
    }
}
