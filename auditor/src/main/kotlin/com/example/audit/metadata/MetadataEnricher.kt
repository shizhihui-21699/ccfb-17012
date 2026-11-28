package com.example.audit.metadata

import com.example.audit.asm.AsmScanner
import com.example.audit.model.KotlinVisibility
import com.example.audit.model.MemberRecord

/**
 * 反序列化每个类的 kotlin.Metadata 注解,把源码可见性(internal/private/...)
 * 回填到 ASM 产出的 [MemberRecord],并建立 JVM 符号 -> 源码声明的映射。
 *
 * 实际的元数据库调用在 [MetadataBridge](Java)中完成,原因见该类注释。
 * 注解(@PublishedApi / @JvmSynthetic)的识别在规则层基于 ASM 读到的
 * 注解描述符 / ACC_SYNTHETIC 完成。
 */
class MetadataEnricher {

    data class EnrichedClass(
        val internalName: String,
        val classRecord: MemberRecord,
        val members: List<MemberRecord>,
        val classVisibility: KotlinVisibility,
    )

    fun enrich(scan: AsmScanner.ClassScan): EnrichedClass {
        val raw = scan.rawMetadata
            ?: return EnrichedClass(
                scan.internalName, scan.classRecord, scan.members, KotlinVisibility.UNKNOWN,
            )

        val info = MetadataBridge.parse(
            raw.kind,
            raw.metadataVersion,
            raw.data1,
            raw.data2,
            raw.packageName,
            raw.extraInt,
        ) ?: return EnrichedClass(
            scan.internalName, scan.classRecord, scan.members, KotlinVisibility.UNKNOWN,
        )

        // JVM 符号(name+descriptor) -> 源码可见性
        val visibilityByJvmKey = HashMap<String, KotlinVisibility>()
        val kotlinNameByJvmKey = HashMap<String, String>()

        info.functions().forEach { fn ->
            if (fn.jvmName() != null && fn.jvmDesc() != null) {
                val key = fn.jvmName() + fn.jvmDesc()
                val vis = mapVisibility(fn.visibility())
                visibilityByJvmKey[key] = vis
                kotlinNameByJvmKey[key] = fn.kotlinName()
            }
        }
        info.constructors().forEach { ctor ->
            if (ctor.jvmName() != null && ctor.jvmDesc() != null) {
                val key = ctor.jvmName() + ctor.jvmDesc()
                visibilityByJvmKey[key] = mapVisibility(ctor.visibility())
                kotlinNameByJvmKey[key] = "<init>"
            }
        }
        info.properties().forEach { prop ->
            val vis = mapVisibility(prop.visibility())
            if (prop.fieldName() != null && prop.fieldDesc() != null) {
                val key = prop.fieldName() + prop.fieldDesc()
                visibilityByJvmKey[key] = vis
                kotlinNameByJvmKey[key] = prop.kotlinName()
            }
            if (prop.getterName() != null && prop.getterDesc() != null) {
                val key = prop.getterName() + prop.getterDesc()
                visibilityByJvmKey[key] = vis
                kotlinNameByJvmKey[key] = prop.kotlinName()
            }
        }

        val classVisibility = mapVisibility(info.classVisibility() ?: "UNKNOWN")
        val enrichedClassRecord = scan.classRecord.copy(kotlinVisibility = classVisibility)
        val enrichedMembers = scan.members.map { record ->
            val key = record.memberName + record.descriptor
            val vis = visibilityByJvmKey[key]
            if (vis != null) {
                record.copy(
                    kotlinVisibility = vis,
                    kotlinName = kotlinNameByJvmKey[key] ?: record.kotlinName,
                )
            } else {
                record
            }
        }
        return EnrichedClass(scan.internalName, enrichedClassRecord, enrichedMembers, classVisibility)
    }

    private fun mapVisibility(raw: String): KotlinVisibility = when (raw) {
        "INTERNAL" -> KotlinVisibility.INTERNAL
        "PRIVATE" -> KotlinVisibility.PRIVATE
        "PROTECTED" -> KotlinVisibility.PROTECTED
        "PUBLIC" -> KotlinVisibility.PUBLIC
        "LOCAL" -> KotlinVisibility.LOCAL
        else -> KotlinVisibility.UNKNOWN
    }
}
