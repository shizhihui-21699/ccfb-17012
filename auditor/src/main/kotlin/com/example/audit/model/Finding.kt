package com.example.audit.model

/**
 * 一条审计发现。[evidence] 给出 javap 风格的事实片段,
 * [attack] 描述外部代码如何实际触达,[remediation] 给出加固方向。
 */
data class Finding(
    val severity: Severity,
    val kind: FindingKind,
    val jvmClassName: String,
    val member: String,
    val descriptor: String,
    val jvmAccess: JvmAccess,
    val kotlinVisibility: KotlinVisibility,
    val evidence: String,
    val attack: String,
    val remediation: String,
)

data class AuditReport(
    val target: String,
    val classesScanned: Int,
    val membersScanned: Int,
    val findings: List<Finding>,
) {
    fun bySeverity(): Map<Severity, List<Finding>> =
        findings.groupBy { it.severity }.toSortedMap(compareByDescending { it.rank })

    val criticalCount: Int get() = findings.count { it.severity == Severity.CRITICAL }
    val highCount: Int get() = findings.count { it.severity == Severity.HIGH }
    val mediumCount: Int get() = findings.count { it.severity == Severity.MEDIUM }
    val lowCount: Int get() = findings.count { it.severity == Severity.LOW }
}
