package com.example.audit.asm

import com.example.audit.model.JvmAccess
import com.example.audit.model.KotlinVisibility
import com.example.audit.model.MemberKind
import com.example.audit.model.MemberRecord
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.FieldVisitor
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes
import java.io.File
import java.util.zip.ZipFile

/**
 * 用 ASM 读取 class 字节码,只记录 JVM 事实(访问标志、合成标志、注解描述符)。
 * Kotlin 源码可见性此时统一为 UNKNOWN,由 [com.example.audit.metadata.MetadataEnricher] 回填。
 */
class AsmScanner {

    data class ClassScan(
        val internalName: String,
        val classRecord: MemberRecord,
        val members: List<MemberRecord>,
        val rawMetadata: RawKotlinMetadata?,
    )

    data class RawKotlinMetadata(
        val kind: Int,
        val metadataVersion: IntArray,
        val data1: Array<String>,
        val data2: Array<String>,
        val packageName: String?,
        val extraInt: Int,
    )

    private val annotationDesc = "Lkotlin/Metadata;"

    fun scan(target: File): List<ClassScan> {
        val classBytes = readClassBytes(target)
        return classBytes.map { (name, bytes) -> scanClass(name, bytes) }
    }

    private fun readClassBytes(target: File): List<Pair<String, ByteArray>> =
        if (target.isDirectory) {
            target.walkTopDown()
                .filter { it.isFile && it.name.endsWith(".class") }
                .map { it.invariantSeparatorsPath.removePrefix(target.invariantSeparatorsPath).trimStart('/') to it.readBytes() }
                .toList()
        } else {
            ZipFile(target).use { zip ->
                zip.entries().asSequence()
                    .filter { it.name.endsWith(".class") }
                    .map { entry -> entry.name to zip.getInputStream(entry).readBytes() }
                    .toList()
            }
        }

    private fun scanClass(internalPath: String, bytes: ByteArray): ClassScan {
        val reader = ClassReader(bytes)
        var rawMeta: RawKotlinMetadata? = null
        val members = mutableListOf<MemberRecord>()
        val classAnnotations = mutableListOf<String>()

        val visitor = object : ClassVisitor(Opcodes.ASM9) {
            override fun visit(
                version: Int, access: Int, name: String, signature: String?,
                superName: String?, interfaces: Array<out String>?,
            ) {
                classAnnotations.clear()
            }

            override fun visitAnnotation(descriptor: String, visible: Boolean): org.objectweb.asm.AnnotationVisitor? {
                classAnnotations += descriptor
                if (descriptor == annotationDesc) {
                    return object : org.objectweb.asm.AnnotationVisitor(Opcodes.ASM9) {
                        private var kind = 1
                        private var mv = intArrayOf()
                        private var d1 = arrayOf<String>()
                        private var d2 = arrayOf<String>()
                        private var pkg: String? = null
                        private var extra = 0

                        override fun visit(annKey: String?, value: Any?) {
                            when (annKey) {
                                "k" -> kind = value as Int
                                "mv" -> mv = (value as IntArray).copyOf()
                                "pn" -> pkg = value as String?
                                "xi" -> extra = value as Int
                            }
                        }

                        override fun visitArray(annKey: String): org.objectweb.asm.AnnotationVisitor? =
                            object : org.objectweb.asm.AnnotationVisitor(Opcodes.ASM9) {
                                val collected = mutableListOf<String>()
                                override fun visit(ignored: String?, value: Any?) {
                                    if (value is String) collected += value
                                }
                                override fun visitEnd() {
                                    when (annKey) {
                                        "d1" -> d1 = collected.toTypedArray()
                                        "d2" -> d2 = collected.toTypedArray()
                                    }
                                }
                            }

                        override fun visitEnd() {
                            rawMeta = RawKotlinMetadata(kind, mv, d1, d2, pkg, extra)
                        }
                    }
                }
                return null
            }

            override fun visitMethod(
                access: Int, methodName: String, descriptor: String,
                signature: String?, exceptions: Array<out String>?,
            ): MethodVisitor {
                val annos = mutableListOf<String>()
                return object : MethodVisitor(Opcodes.ASM9) {
                    override fun visitAnnotation(desc: String, visible: Boolean) =
                        null.also { annos += desc }
                    override fun visitEnd() {
                        members += buildRecord(
                            reader.className, methodName, descriptor,
                            if (methodName == "<init>") MemberKind.CONSTRUCTOR else MemberKind.METHOD,
                            access, isSynthetic(access), annos,
                        )
                    }
                }
            }

            override fun visitField(
                access: Int, fieldName: String, descriptor: String,
                signature: String?, value: Any?,
            ): FieldVisitor {
                val annos = mutableListOf<String>()
                return object : FieldVisitor(Opcodes.ASM9) {
                    override fun visitAnnotation(desc: String, visible: Boolean) =
                        null.also { annos += desc }
                    override fun visitEnd() {
                        members += buildRecord(
                            reader.className, fieldName, descriptor,
                            MemberKind.FIELD, access, isSynthetic(access), annos,
                        )
                    }
                }
            }
        }
        reader.accept(visitor, ClassReader.SKIP_CODE or ClassReader.SKIP_FRAMES)

        val classRecord = MemberRecord(
            ownerClass = reader.className,
            memberName = reader.className.substringAfterLast('/'),
            descriptor = "class ${reader.className.replace('/', '.')}",
            kind = MemberKind.CLASS,
            jvmAccess = mapAccess(reader.access),
            jvmFlags = flagNames(reader.access, isClass = true),
            kotlinVisibility = KotlinVisibility.UNKNOWN,
            kotlinName = null,
            isSynthetic = isSynthetic(reader.access),
            isDeprecated = classAnnotations.contains("Ljava/lang/Deprecated;"),
            annotations = classAnnotations,
        )
        return ClassScan(reader.className, classRecord, members, rawMeta)
    }

    private fun buildRecord(
        owner: String, name: String, descriptor: String, kind: MemberKind,
        access: Int, synthetic: Boolean, annos: List<String>,
    ) = MemberRecord(
        ownerClass = owner,
        memberName = name,
        descriptor = descriptor,
        kind = kind,
        jvmAccess = mapAccess(access),
        jvmFlags = flagNames(access, isClass = false),
        kotlinVisibility = KotlinVisibility.UNKNOWN,
        kotlinName = null,
        isSynthetic = synthetic,
        isDeprecated = annos.contains("Ljava/lang/Deprecated;"),
        annotations = annos,
    )

    private fun mapAccess(access: Int): JvmAccess = when {
        access and Opcodes.ACC_PRIVATE != 0 -> JvmAccess.PRIVATE
        access and Opcodes.ACC_PROTECTED != 0 -> JvmAccess.PROTECTED
        access and Opcodes.ACC_PUBLIC != 0 -> JvmAccess.PUBLIC
        else -> JvmAccess.PACKAGE_PRIVATE
    }

    private fun isSynthetic(access: Int): Boolean = access and Opcodes.ACC_SYNTHETIC != 0

    private fun flagNames(access: Int, isClass: Boolean): List<String> {
        val names = mutableListOf<String>()
        val candidates = listOf(
            Opcodes.ACC_PUBLIC to "public",
            Opcodes.ACC_PRIVATE to "private",
            Opcodes.ACC_PROTECTED to "protected",
            Opcodes.ACC_STATIC to "static",
            Opcodes.ACC_FINAL to "final",
            Opcodes.ACC_SYNTHETIC to "synthetic",
            Opcodes.ACC_BRIDGE to "bridge",
            Opcodes.ACC_VOLATILE to "volatile",
        )
        for ((flag, label) in candidates) if (access and flag != 0) names += label
        return names
    }
}
