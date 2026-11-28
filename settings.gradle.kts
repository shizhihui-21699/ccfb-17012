rootProject.name = "kotlin-binary-visibility-audit"

include(
    "cashdesk-sdk-vuln",
    "cashdesk-sdk-hardened",
    "java-caller",
    "auditor",
    "verification",
)

dependencyResolutionManagement {
    repositories {
        maven("https://dl.google.com/dl/android/maven2")
        mavenCentral()
    }
}
