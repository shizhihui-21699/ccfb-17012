plugins {
    kotlin("jvm")
    application
}

kotlin { jvmToolchain(21) }

dependencies {
    implementation("org.ow2.asm:asm:9.7.1")
    implementation("org.ow2.asm:asm-tree:9.7.1")
    implementation("com.android.tools:r8:8.7.18")
    implementation(project(":auditor"))
}

application {
    mainClass.set("com.example.verify.VerifyCliKt")
}

tasks.register("printCp") {
    doLast {
        configurations.runtimeClasspath.get().files.forEach { println("FILE: " + it.name) }
    }
}
