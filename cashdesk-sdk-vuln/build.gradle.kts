plugins {
    kotlin("jvm")
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        // 不开 Xjsr305=strict,模拟真实 SDK 的默认编译配置
        freeCompilerArgs.add("-Xjvm-default=all")
    }
}
