package com.example.audit.engine

import com.example.audit.asm.SensitivityHeuristics
import com.example.audit.metadata.MetadataEnricher
import com.example.audit.model.Finding
import com.example.audit.model.FindingKind
import com.example.audit.model.JvmAccess
import com.example.audit.model.KotlinVisibility
import com.example.audit.model.MemberKind
import com.example.audit.model.MemberRecord
import com.example.audit.model.Severity

/**
 * 审计规则引擎。
 *
 * 判定原则:以 JVM 访问标志为"外部是否真的能调用"的事实来源,
 * Kotlin 元数据只用于解释源码意图(internal/private),两者落差即为泄漏。
 *
 * 评级校准:
 *  - CRITICAL:无需前置条件即可直接调用,且直接作用于安全开关/免校验/密钥
 *  - HIGH:可直接调用的受限声明,语义敏感但非一键绕过
 *  - MEDIUM:需要同包名/反射等额外条件,或仅为编译期隐藏(@JvmSynthetic)
 *  - LOW:信息性提示(反射可达的 private、无元数据的公开类)
 * 公开 API(Kotlin public 且 JVM public)不产生发现。
 */
class RuleEngine(
    @Suppress("unused") private val publicApiPrefixes: List<String> = emptyList(),
) {

    private val publishedApiDesc = "Lkotlin/PublishedApi;"
    // 注:@JvmSynthetic 是 SOURCE 保留,字节码里不存在注解,只留下 ACC_SYNTHETIC 标志

    fun evaluate(enriched: List<MetadataEnricher.EnrichedClass>): List<Finding> =
        enriched.flatMap { ec -> evaluateClass(ec) }

    private fun evaluateClass(ec: MetadataEnricher.EnrichedClass): List<Finding> {
        val out = mutableListOf<Finding>()
        val cr = ec.classRecord

        // 类级:internal 类被编译成 public class。敏感命名(门控/测试钩子)才给 CRITICAL
        if (cr.kotlinVisibility == KotlinVisibility.INTERNAL &&
            cr.jvmAccess == JvmAccess.PUBLIC
        ) {
            val severity = if (SensitivityHeuristics.score(cr.jvmClassName, cr.memberName) >= 2) {
                Severity.CRITICAL
            } else {
                Severity.HIGH
            }
            out += finding(
                severity = severity,
                kind = FindingKind.INTERNAL_TO_PUBLIC,
                record = cr,
                evidence = "internal class -> ${cr.jvmFlags.joinToString(" ")} class ${cr.jvmClassName}",
                attack = "外部 Java 可直接 Class.forName(\"${cr.jvmClassName}\") 加载并实例化,internal 仅靠名称改写,无访问控制",
                remediation = "移除发布产物中的测试/门控类;或下沉为 private 嵌套类;R8 allowaccessmodification + 重命名/裁剪",
            )
        }

        // 无 Kotlin 元数据的公开类:仅当类名不像 Kotlin 文件 facade(*Kt)时才提示,
        // 因为 *Kt 类承载的是顶层函数,元数据挂在 FileFacade/MultiFileClassPart 上而非类上
        if (cr.kotlinVisibility == KotlinVisibility.UNKNOWN &&
            cr.jvmAccess == JvmAccess.PUBLIC &&
            !cr.memberName.endsWith("Kt")
        ) {
            out += finding(
                severity = Severity.LOW,
                kind = FindingKind.UNKNOWN_METADATA,
                record = cr,
                evidence = "public class ${cr.jvmClassName} 无 Kotlin 元数据,无法核对源码可见性",
                attack = "无法确认该类是否本应公开,需人工复核",
                remediation = "确认来源;非 SDK 合同类应收紧访问级别或加入混淆",
            )
        }

        ec.members.forEach { member -> out += evaluateMember(ec, member) }
        return out
    }

    private fun evaluateMember(
        ec: MetadataEnricher.EnrichedClass,
        m: MemberRecord,
    ): List<Finding> {
        val out = mutableListOf<Finding>()
        val sensitivity = SensitivityHeuristics.score(m.jvmClassName, m.memberName)
        val isPublishedApi = m.annotations.contains(publishedApiDesc)
        val name = m.memberName
        val sourceVisible = m.kotlinVisibility

        // 公开 API:Kotlin public + JVM public 是合同表面,不报($default 合成方法除外,单独评估)
        val isPublicApiSurface =
            sourceVisible == KotlinVisibility.PUBLIC && m.jvmAccess.directlyCallable

        // 1) internal 成员 -> 字节码 public(核心问题)
        // 带 @PublishedApi 的 internal 成员归到规则 2,这里跳过避免重复
        if (sourceVisible == KotlinVisibility.INTERNAL &&
            m.jvmAccess.directlyCallable &&
            !isPublishedApi
        ) {
            // 可变静态安全开关单独走 CRITICAL 规则,这里不重复
            val mutableGate = m.kind == MemberKind.FIELD &&
                m.jvmFlags.contains("static") && !m.jvmFlags.contains("final") && sensitivity >= 2
            if (!mutableGate) {
                out += finding(
                    severity = if (sensitivity >= 2) Severity.HIGH else Severity.MEDIUM,
                    kind = FindingKind.INTERNAL_TO_PUBLIC,
                    record = m,
                    evidence = "Kotlin internal, JVM=${m.jvmAccess.label} ${m.jvmFlags.joinToString(" ")}: ${sigOf(m)}",
                    attack = "按改写名 ${m.memberName} 即可从外部 Java 直接调用(internal 后缀 \$<module> 可通过 javap 读出)",
                    remediation = "改为 private 实现细节并提供受控公开入口;或 @JvmPackagePrivate/R8 allowaccessmodification 收紧;测试入口不进发布包",
                )
            }
        }

        // 2) @PublishedApi 提升:编译器强制把 internal 提升为字节码 public
        if (isPublishedApi && m.jvmAccess.directlyCallable) {
            out += publishedApiFinding(m, sensitivity)
        }

        // 3) 默认参数 $default 合成方法
        if (name.endsWith("\$default") && m.kind == MemberKind.METHOD) {
            // 源函数是公开 API(如 data class.copy):这是 Kotlin 公开 ABI 的一部分,不报
            val underlyingName = name.removeSuffix("\$default")
            val underlyingIsPublic = ec.members.any {
                it.memberName == underlyingName &&
                    it.kotlinVisibility == KotlinVisibility.PUBLIC &&
                    it.jvmAccess.directlyCallable
            }
            if (!underlyingIsPublic) {
                when {
                    m.jvmAccess.directlyCallable -> out += finding(
                        severity = if (sensitivity >= 2) Severity.HIGH else Severity.MEDIUM,
                        kind = FindingKind.SYNTHETIC_DEFAULT_ACCESSOR,
                        record = m,
                        evidence = "默认参数合成方法 JVM=${m.jvmAccess.label}: ${sigOf(m)}(源函数可见性=$sourceVisible)",
                        attack = "外部 Java 可直接调用 \$default,通过位掩码选择默认参数路径,绕开工厂/校验逻辑",
                        remediation = "敏感函数去掉默认参数改为显式重载;或让默认实现走 private;R8 allowaccessmodification 后该方法可被收紧/内联消除",
                    )
                    m.jvmAccess == JvmAccess.PACKAGE_PRIVATE -> out += finding(
                        severity = Severity.MEDIUM,
                        kind = FindingKind.PACKAGE_PRIVATE_ESCAPE,
                        record = m,
                        evidence = "private 顶层函数的 \$default 合成方法为包级私有: ${sigOf(m)}",
                        attack = "外部在自己的 jar 里放同名包(Java 分包)即可直接调用;反射亦可 setAccessible 触达",
                        remediation = "去除默认参数;R8 allowaccessmodification + 重命名;发布前裁剪私有顶层工具",
                    )
                    m.jvmAccess == JvmAccess.PRIVATE -> out += finding(
                        severity = Severity.LOW,
                        kind = FindingKind.REFLECTION_REACHABLE_PRIVATE,
                        record = m,
                        evidence = "private 合成方法: ${sigOf(m)}",
                        attack = "普通调用不可达;Android 无 SecurityManager 时反射 setAccessible 仍可触达",
                        remediation = "确认不含硬编码密钥;敏感数据不放 JVM 字段",
                    )
                }
            }
        }

        // 4) @JvmSynthetic:Java 编译期隐藏但反射可达。
        // 该注解 SOURCE 保留,字节码里体现为 ACC_SYNTHETIC。需要排除编译器内部产物:
        //  \$default / \$annotations / lambda / bridge。构造器不在此规则范围
        // (伴生 marker 构造器、data class 位掩码构造器都是编译器合成,非源码声明)。
        val explicitSynthetic = m.isSynthetic &&
            m.kind == MemberKind.METHOD &&
            !name.endsWith("\$default") &&
            !name.endsWith("\$annotations") &&
            !name.contains("\$lambda") &&
            !m.jvmFlags.contains("bridge")
        if (explicitSynthetic && m.jvmAccess.directlyCallable) {
            out += finding(
                severity = Severity.MEDIUM,
                kind = FindingKind.JVM_SYNTHETIC_ONLY,
                record = m,
                evidence = "@JvmSynthetic -> ACC_SYNTHETIC, JVM=${m.jvmAccess.label}: ${sigOf(m)}",
                attack = "Java 源码无法编译期引用,但 Class.getDeclaredMethod 反射可正常调用,且 Kotlin 侧完全公开",
                remediation = "不要把 @JvmSynthetic 当作安全边界;敏感逻辑改为 private + 受控门面",
            )
        }

        // 5) 伴生/object 常量泄漏:只对非 public 的源码可见性(internal/private)报,避免与规则1重复
        if (m.kind == MemberKind.FIELD &&
            m.jvmAccess.directlyCallable &&
            m.jvmFlags.contains("static") &&
            (sourceVisible == KotlinVisibility.INTERNAL || sourceVisible == KotlinVisibility.PRIVATE)
        ) {
            out += finding(
                severity = Severity.HIGH,
                kind = FindingKind.COMPANION_CONSTANT_LEAK,
                record = m,
                evidence = "受限($sourceVisible)属性在宿主类生成 JVM=${m.jvmAccess.label} static 字段: ${sigOf(m)}",
                attack = "外部 Java 可直接读取宿主类上的 public static 字段(const 还会被内联进调用方字节码)",
                remediation = "const 改运行时计算并存放于 private;密钥不进 SDK;R8 重命名非公开字段",
            )
        }

        // 6) 可变静态安全开关:最高优先级,一键关闭校验
        if (m.kind == MemberKind.FIELD &&
            m.jvmAccess.directlyCallable &&
            m.jvmFlags.contains("static") &&
            !m.jvmFlags.contains("final") &&
            sensitivity >= 2
        ) {
            out += finding(
                severity = Severity.CRITICAL,
                kind = FindingKind.MUTABLE_SENSITIVE_STATE,
                record = m,
                evidence = "非 final 静态字段 JVM=${m.jvmAccess.label}: ${sigOf(m)}",
                attack = "外部可直接 putstatic 改写安全开关/模式位,关闭签名校验",
                remediation = "删除运行时可变门控;改为构建期裁剪的测试夹具;必须保留时设为 private final 并封装不可变判定",
            )
        }

        // 7) 无元数据的公开类只在类级报(且降级为信息性);成员级不再产生 UNKNOWN_METADATA 噪音
        // 8) private 敏感成员仅反射可达:信息性,限敏感命名
        if (m.jvmAccess == JvmAccess.PRIVATE &&
            !name.endsWith("\$default") &&
            sensitivity >= 2
        ) {
            out += finding(
                severity = Severity.LOW,
                kind = FindingKind.REFLECTION_REACHABLE_PRIVATE,
                record = m,
                evidence = "private 成员但命名敏感: ${sigOf(m)}",
                attack = "反射 + setAccessible 可读写字段/调用方法(Android 默认无 SecurityManager)",
                remediation = "敏感值不硬编码;关键状态不长期驻留字段;必要时 native/服务端校验",
            )
        }

        return out
    }

    private fun publishedApiFinding(m: MemberRecord, sensitivity: Int): Finding = finding(
        severity = if (sensitivity >= 2) Severity.HIGH else Severity.MEDIUM,
        kind = FindingKind.PUBLISHED_API_PROMOTION,
        record = m,
        evidence = "@PublishedApi 且 JVM=${m.jvmAccess.label}: ${sigOf(m)}",
        attack = "为支持 inline 内联,编译器强制把该 internal 成员提升为 public,外部可直接按名调用",
        remediation = "确保 @PublishedApi 成员不含敏感逻辑;把密钥/门控移出 inline 可达范围;R8 重命名",
    )

    private fun sigOf(m: MemberRecord): String = when (m.kind) {
        MemberKind.CLASS -> m.descriptor
        MemberKind.FIELD -> "${m.jvmClassName}.${m.memberName}: ${m.descriptor}"
        else -> "${m.jvmClassName}.${m.memberName}${m.descriptor}"
    }

    private fun finding(
        severity: Severity,
        kind: FindingKind,
        record: MemberRecord,
        evidence: String,
        attack: String,
        remediation: String,
    ) = Finding(
        severity = severity,
        kind = kind,
        jvmClassName = record.jvmClassName,
        member = record.memberName,
        descriptor = record.descriptor,
        jvmAccess = record.jvmAccess,
        kotlinVisibility = record.kotlinVisibility,
        evidence = evidence,
        attack = attack,
        remediation = remediation,
    )
}
