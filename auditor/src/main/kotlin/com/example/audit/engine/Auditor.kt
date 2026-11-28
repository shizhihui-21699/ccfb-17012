package com.example.audit.engine

import com.example.audit.asm.AsmScanner
import com.example.audit.metadata.MetadataEnricher
import com.example.audit.model.AuditReport
import java.io.File

/** 串联 ASM 扫描 -> 元数据回填 -> 规则评级。 */
class Auditor(
    private val publicApiPrefixes: List<String> = emptyList(),
) {
    private val scanner = AsmScanner()
    private val enricher = MetadataEnricher()
    private val engine = RuleEngine(publicApiPrefixes)

    fun audit(target: File): AuditReport {
        val scans = scanner.scan(target)
        val enriched = scans.map { enricher.enrich(it) }
        val findings = engine.evaluate(enriched)
            .sortedWith(
                compareByDescending<com.example.audit.model.Finding> { it.severity.rank }
                    .thenBy { it.jvmClassName }
                    .thenBy { it.member },
            )
        val memberCount = enriched.sumOf { it.members.size }
        return AuditReport(
            target = target.absolutePath,
            classesScanned = enriched.size,
            membersScanned = memberCount,
            findings = findings,
        )
    }
}
