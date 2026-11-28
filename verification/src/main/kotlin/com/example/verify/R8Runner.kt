package com.example.verify

import com.android.tools.r8.JdkClassFileProvider
import com.android.tools.r8.OutputMode
import com.android.tools.r8.R8
import com.android.tools.r8.R8Command
import java.nio.file.Path
import kotlin.io.path.createDirectories
import kotlin.io.path.deleteIfExists
import kotlin.io.path.exists

/**
 * 用 R8 以 ClassFile(非 dex)模式处理 SDK jar,在桌面 JVM 上即可复现
 * Android 发布构建的压缩、访问标志收紧与混淆效果。
 */
class R8Runner {

    fun run(
        programJar: Path,
        libraryJars: List<Path>,
        proguardConfig: Path,
        outputJar: Path,
        mappingFile: Path,
    ) {
        if (outputJar.exists()) outputJar.deleteIfExists()
        outputJar.parent.createDirectories()
        mappingFile.parent.createDirectories()

        val builder = R8Command.builder()
            .setOutput(outputJar, OutputMode.ClassFile)
            .addProguardConfigurationFiles(proguardConfig)
            .setProguardMapOutputPath(mappingFile)
            .addProgramFiles(programJar)

        // JDK 平台类(java.lang/*、javax.crypto/* 等)通过 jrt 文件系统提供,
        // R8 不能直接读取 $JAVA_HOME/lib/modules 这个 jimage
        val jdkProvider: JdkClassFileProvider = JdkClassFileProvider.fromSystemJdk() as JdkClassFileProvider
        try {
            builder.addLibraryResourceProvider(jdkProvider)
            libraryJars.forEach { builder.addLibraryFiles(it) }
            R8.run(builder.build())
        } finally {
            jdkProvider.close()
        }
    }
}
