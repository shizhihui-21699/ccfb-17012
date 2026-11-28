package com.example.audit.asm

/** 敏感语义关键词:命中越多,成员被滥用后的业务后果越严重,评级越高。 */
object SensitivityHeuristics {

    private val criticalKeywords = listOf(
        "gate", "bypass", "disable", "skip", "force", "secret", "token", "password",
        "credential", "master", "backdoor", "test", "debug", "hook", "verify", "sign",
    )

    private val highKeywords = listOf(
        "internal", "crypto", "hmac", "sha", "key", "accept", "auth",
    )

    fun score(className: String, memberName: String): Int {
        val haystack = "$className $memberName".lowercase()
        var score = 0
        if (criticalKeywords.any { haystack.contains(it) }) score += 2
        if (highKeywords.any { haystack.contains(it) }) score += 1
        return score
    }
}
