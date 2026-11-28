package com.example.verify

import com.example.audit.asm.AsmScanner
import org.objectweb.asm.Opcodes
import java.io.File

/**
 * 公开 API 二进制兼容性比对。
 *
 * 抽取两个产物(原始 SDK vs 混淆后 SDK)中所有 public/protected 类成员,
 * 验证基线里的每个公开符号在新产物中仍然存在且签名一致。
 * 这是"正常对外公开的支付接口和 Java 调用方兼容性不能被破坏"的自动化闸门。
 */
class ApiCompatibilityChecker {

    data class ApiSymbol(
        val className: String,
        val member: String,
        val descriptor: String,
        val access: Int,
    ) {
        val key: String get() = "$className#$member$descriptor"
    }

    data class CompatReport(
        val baselineCount: Int,
        val candidateCount: Int,
        val missing: List<ApiSymbol>,
        val descriptorChanged: List<Pair<ApiSymbol, ApiSymbol>>,
    ) {
        val compatible: Boolean get() = missing.isEmpty() && descriptorChanged.isEmpty()
    }

    fun compare(baseline: File, candidate: File, publicApiClasses: Set<String>): CompatReport {
        val baseSymbols = extractPublicApi(baseline).filter { it.className in publicApiClasses }
        val candSymbols = extractPublicApi(candidate).filter { it.className in publicApiClasses }
        val candidateByKey = candSymbols.associateBy { it.key }
        val candidateByName = candSymbols.groupBy { "${it.className}#${it.member}" }

        val missing = mutableListOf<ApiSymbol>()
        val changed = mutableListOf<Pair<ApiSymbol, ApiSymbol>>()

        baseSymbols.forEach { base ->
            val exact = candidateByKey[base.key]
            if (exact == null) {
                val sameName = candidateByName["${base.className}#${base.member}"]
                if (sameName.isNullOrEmpty()) {
                    missing += base
                } else {
                    // 名字还在但描述符变了(破坏性签名变更)
                    changed += base to sameName.first()
                }
            }
        }
        return CompatReport(baseSymbols.size, candSymbols.size, missing, changed)
    }

    private fun extractPublicApi(target: File): List<ApiSymbol> {
        val scans = AsmScanner().scan(target)
        val out = mutableListOf<ApiSymbol>()
        scans.forEach { scan ->
            val classPublic = scan.classRecord.jvmAccess.directlyCallable
            if (classPublic) {
                out += ApiSymbol(
                    scan.classRecord.jvmClassName,
                    "<class>",
                    scan.classRecord.descriptor,
                    accessFlagsOf(scan.classRecord.jvmFlags),
                )
            }
            scan.members
                .filter { it.jvmAccess.directlyCallable }
                .forEach { m ->
                    out += ApiSymbol(
                        m.jvmClassName, m.memberName, m.descriptor,
                        accessFlagsOf(m.jvmFlags),
                    )
                }
        }
        return out
    }

    private fun accessFlagsOf(flags: List<String>): Int {
        var acc = 0
        if ("public" in flags) acc = acc or Opcodes.ACC_PUBLIC
        if ("protected" in flags) acc = acc or Opcodes.ACC_PROTECTED
        if ("static" in flags) acc = acc or Opcodes.ACC_STATIC
        if ("final" in flags) acc = acc or Opcodes.ACC_FINAL
        return acc
    }
}
