package com.example.audit

import com.example.audit.asm.AsmScanner
import com.example.audit.engine.RuleEngine
import com.example.audit.metadata.MetadataEnricher
import com.example.audit.model.FindingKind
import com.example.audit.model.Severity
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 用真实编译产物作为固定夹具,固化审计规则的判定与评级。
 * 夹具路径通过系统属性 sdk.classes.dir 注入(Gradle test 任务配置)。
 */
class AuditRulesTest {

    private val classesDir: File
        get() = File(System.getProperty("sdk.classes.dir") ?: error("缺少 sdk.classes.dir"))

    private fun findings() = Auditor().audit(classesDir).findings

    private fun Auditor() = com.example.audit.engine.Auditor()

    @Test
    fun `internal 门控类被识别为高危暴露`() {
        val hit = findings().filter {
            it.jvmClassName.endsWith("SignGate") && it.kind == FindingKind.INTERNAL_TO_PUBLIC
        }
        assertTrue(hit.isNotEmpty(), "应报告 SignGate 的 internal->public 暴露")
        assertTrue(hit.all { it.severity.rank >= Severity.HIGH.rank })
    }

    @Test
    fun `可变静态签名开关评级为 CRITICAL`() {
        val hit = findings().filter { it.kind == FindingKind.MUTABLE_SENSITIVE_STATE }
        assertTrue(hit.isNotEmpty(), "应检出可变静态安全开关")
        assertTrue(hit.all { it.severity == Severity.CRITICAL })
    }

    @Test
    fun `默认参数 default 合成方法被检出`() {
        val hit = findings().filter { it.kind == FindingKind.SYNTHETIC_DEFAULT_ACCESSOR }
        assertTrue(hit.isNotEmpty(), "应检出可外部调用的 \$default 合成方法")
    }

    @Test
    fun `私有顶层函数的包级私有合成方法被检出`() {
        val hit = findings().filter { it.kind == FindingKind.PACKAGE_PRIVATE_ESCAPE }
        assertTrue(hit.isNotEmpty(), "应检出包级私有的 \$default 逃逸面")
    }

    @Test
    fun `PublishedApi 提升被识别`() {
        val hit = findings().filter { it.kind == FindingKind.PUBLISHED_API_PROMOTION }
        assertTrue(hit.isNotEmpty(), "应识别 @PublishedApi 导致的提升")
    }

    @Test
    fun `公开 data class 的 copy default 不产生误报`() {
        // PaymentRequest/PaymentResult 是公开 ABI,其 copy$default 不应报为敏感逃逸
        val falsePositive = findings().filter {
            it.jvmClassName.endsWith("PaymentRequest") &&
                it.member.contains("copy\$default") &&
                it.kind == FindingKind.SYNTHETIC_DEFAULT_ACCESSOR
        }
        assertTrue(falsePositive.isEmpty(), "公开 API 的 copy\$default 不应误报")
    }

    @Test
    fun `ASM 扫描与元数据回填产出的类数量一致`() {
        val scans = AsmScanner().scan(classesDir)
        val enriched = scans.map { MetadataEnricher().enrich(it) }
        assertEquals(scans.size, enriched.size)
        // 内部类应能从元数据还原出 internal 可见性
        val gate = enriched.first { it.classRecord.jvmClassName.endsWith("SignGate") }
        assertEquals(
            com.example.audit.model.KotlinVisibility.INTERNAL,
            gate.classVisibility,
        )
    }

    @Test
    fun `引擎对空输入不产生发现`() {
        val report = RuleEngine().evaluate(emptyList())
        assertTrue(report.isEmpty())
    }
}
