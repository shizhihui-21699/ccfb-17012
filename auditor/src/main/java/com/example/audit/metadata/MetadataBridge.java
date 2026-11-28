package com.example.audit.metadata;

import kotlinx.metadata.Attributes;
import kotlinx.metadata.KmClass;
import kotlinx.metadata.KmConstructor;
import kotlinx.metadata.KmFunction;
import kotlinx.metadata.KmPackage;
import kotlinx.metadata.KmProperty;
import kotlinx.metadata.Visibility;
import kotlinx.metadata.jvm.JvmExtensionsKt;
import kotlinx.metadata.jvm.JvmFieldSignature;
import kotlinx.metadata.jvm.JvmMethodSignature;
import kotlinx.metadata.jvm.KotlinClassHeader;
import kotlinx.metadata.jvm.KotlinClassMetadata;
import org.jetbrains.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;

/**
 * Kotlin 元数据解析的 Java 桥接层。
 *
 * 背景:kotlinx-metadata-jvm 的 Attributes / JvmExtensionsKt 等 file-facade 类,
 * 在新版 Kotlin 编译器下无法作为 Kotlin 符号解析(Unresolved reference),
 * 但其字节码是普通 public Java 静态方法,Java 侧调用完全正常。
 * 因此所有元数据库 API 调用收敛到本类,对外只暴露不可变 POJO。
 */
public final class MetadataBridge {

    public record FnInfo(String kotlinName, String visibility,
                         @Nullable String jvmName, @Nullable String jvmDesc) {}

    public record PropInfo(String kotlinName, String visibility,
                           @Nullable String fieldName, @Nullable String fieldDesc,
                           @Nullable String getterName, @Nullable String getterDesc) {}

    public record CtorInfo(String visibility,
                           @Nullable String jvmName, @Nullable String jvmDesc) {}

    public record ClassInfo(@Nullable String classVisibility,
                            List<FnInfo> functions,
                            List<PropInfo> properties,
                            List<CtorInfo> constructors) {}

    private MetadataBridge() {}

    @SuppressWarnings("deprecation")
    @Nullable
    public static ClassInfo parse(int kind, int[] metadataVersion,
                                  String[] data1, String[] data2,
                                  @Nullable String packageName, int extraInt) {
        KotlinClassHeader header = new KotlinClassHeader(
                kind, metadataVersion, data1, data2, null, packageName, extraInt);
        KotlinClassMetadata parsed;
        try {
            parsed = KotlinClassMetadata.readLenient(header);
        } catch (Throwable t) {
            return null;
        }
        if (parsed == null) return null;

        List<FnInfo> functions = new ArrayList<>();
        List<PropInfo> properties = new ArrayList<>();
        List<CtorInfo> constructors = new ArrayList<>();
        String classVisibility = null;

        if (parsed instanceof KotlinClassMetadata.Class cm) {
            KmClass kc = cm.getKmClass();
            classVisibility = mapVisibility(Attributes.getVisibility(kc));
            for (KmFunction fn : kc.getFunctions()) {
                JvmMethodSignature s = JvmExtensionsKt.getSignature(fn);
                functions.add(new FnInfo(
                        fn.getName(), mapVisibility(Attributes.getVisibility(fn)),
                        s == null ? null : s.getName(),
                        s == null ? null : s.getDescriptor()));
            }
            for (KmProperty p : kc.getProperties()) {
                JvmFieldSignature fs = JvmExtensionsKt.getFieldSignature(p);
                JvmMethodSignature gs = JvmExtensionsKt.getGetterSignature(p);
                properties.add(new PropInfo(
                        p.getName(), mapVisibility(Attributes.getVisibility(p)),
                        fs == null ? null : fs.getName(),
                        fs == null ? null : fs.getDescriptor(),
                        gs == null ? null : gs.getName(),
                        gs == null ? null : gs.getDescriptor()));
            }
            for (KmConstructor c : kc.getConstructors()) {
                JvmMethodSignature s = JvmExtensionsKt.getSignature(c);
                constructors.add(new CtorInfo(
                        mapVisibility(Attributes.getVisibility(c)),
                        s == null ? null : s.getName(),
                        s == null ? null : s.getDescriptor()));
            }
        } else if (parsed instanceof KotlinClassMetadata.FileFacade
                || parsed instanceof KotlinClassMetadata.MultiFileClassPart) {
            KmPackage pkg = (parsed instanceof KotlinClassMetadata.FileFacade ff)
                    ? ff.getKmPackage()
                    : ((KotlinClassMetadata.MultiFileClassPart) parsed).getKmPackage();
            for (KmFunction fn : pkg.getFunctions()) {
                JvmMethodSignature s = JvmExtensionsKt.getSignature(fn);
                functions.add(new FnInfo(
                        fn.getName(), mapVisibility(Attributes.getVisibility(fn)),
                        s == null ? null : s.getName(),
                        s == null ? null : s.getDescriptor()));
            }
            for (KmProperty p : pkg.getProperties()) {
                JvmFieldSignature fs = JvmExtensionsKt.getFieldSignature(p);
                JvmMethodSignature gs = JvmExtensionsKt.getGetterSignature(p);
                properties.add(new PropInfo(
                        p.getName(), mapVisibility(Attributes.getVisibility(p)),
                        fs == null ? null : fs.getName(),
                        fs == null ? null : fs.getDescriptor(),
                        gs == null ? null : gs.getName(),
                        gs == null ? null : gs.getDescriptor()));
            }
        } else {
            return null;
        }
        return new ClassInfo(classVisibility, functions, properties, constructors);
    }

    private static String mapVisibility(@Nullable Visibility v) {
        if (v == null) return "UNKNOWN";
        return switch (v) {
            case INTERNAL -> "INTERNAL";
            case PRIVATE, PRIVATE_TO_THIS -> "PRIVATE";
            case PROTECTED -> "PROTECTED";
            case PUBLIC -> "PUBLIC";
            case LOCAL -> "LOCAL";
        };
    }
}
