package com.merchant.shop;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

/**
 * 可达性探针:不实际执行攻击逻辑,只回答"这个符号在当前 classpath 上能否被外部触达"。
 *
 * 用于加固前后、混淆前后的自动化回归对比。对每个目标给出:
 *  - PRESENT_ACCESSIBLE:类可加载且成员可被外部访问(public/protected,或同包 package-private)
 *  - PRESENT_INACCESSIBLE:类可加载,但成员是 private / 跨包 package-private(普通调用不可达,反射 setAccessible 在无 SecurityManager 时仍可绕过)
 *  - ABSENT:类或成员已不存在(混淆重命名/裁剪后通常是这个结果)
 */
public final class ReachabilityProbe {

    public enum Status { PRESENT_ACCESSIBLE, PRESENT_INACCESSIBLE, ABSENT }

    private ReachabilityProbe() {}

    public static Status probeClass(String className) {
        try {
            Class.forName(className, false, ReachabilityProbe.class.getClassLoader());
            return Status.PRESENT_ACCESSIBLE;
        } catch (ClassNotFoundException e) {
            return Status.ABSENT;
        }
    }

    public static Status probeField(String className, String fieldName) {
        try {
            Class<?> owner = Class.forName(className, false, ReachabilityProbe.class.getClassLoader());
            Field field = owner.getDeclaredField(fieldName);
            return classify(field.getModifiers(), owner);
        } catch (ReflectiveOperationException e) {
            return Status.ABSENT;
        }
    }

    public static Status probeMethod(String className, String methodName, Class<?>... params) {
        try {
            Class<?> owner = Class.forName(className, false, ReachabilityProbe.class.getClassLoader());
            Method method = owner.getDeclaredMethod(methodName, params);
            return classify(method.getModifiers(), owner);
        } catch (ReflectiveOperationException e) {
            return Status.ABSENT;
        }
    }

    public static Status probeConstructor(String className, Class<?>... params) {
        try {
            Class<?> owner = Class.forName(className, false, ReachabilityProbe.class.getClassLoader());
            Constructor<?> ctor = owner.getDeclaredConstructor(params);
            return classify(ctor.getModifiers(), owner);
        } catch (ReflectiveOperationException e) {
            return Status.ABSENT;
        }
    }

    private static Status classify(int modifiers, Class<?> owner) {
        if (Modifier.isPrivate(modifiers)) {
            return Status.PRESENT_INACCESSIBLE;
        }
        if (Modifier.isPublic(modifiers) || Modifier.isProtected(modifiers)) {
            return Status.PRESENT_ACCESSIBLE;
        }
        // package-private:只有同一包名下的外部类可直接访问(Java 分包攻击)
        String probePackage = ReachabilityProbe.class.getPackageName();
        int dot = owner.getName().lastIndexOf('.');
        String ownerPackage = dot < 0 ? "" : owner.getName().substring(0, dot);
        return probePackage.equals(ownerPackage)
                ? Status.PRESENT_ACCESSIBLE
                : Status.PRESENT_INACCESSIBLE;
    }
}
