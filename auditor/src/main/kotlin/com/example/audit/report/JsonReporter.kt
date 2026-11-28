package com.example.audit.report

import com.example.audit.model.AuditReport
import org.json.JSONArray
import org.json.JSONObject

/**
 * 机器可读 JSON,供 CI 门禁消费(例如 CRITICAL>0 即失败)。
 * 不引第三方依赖,直接用 org.json(JDK 未内置,这里用最小手写序列化保证零依赖)。
 */
object JsonReporter {

    fun render(report: AuditReport): String {
        val root = JSONObject()
        root.put("target", report.target)
        root.put("classesScanned", report.classesScanned)
        root.put("membersScanned", report.membersScanned)
        root.put("summary", JSONObject().apply {
            put("CRITICAL", report.criticalCount)
            put("HIGH", report.highCount)
            put("MEDIUM", report.mediumCount)
            put("LOW", report.lowCount)
        })
        val arr = JSONArray()
        report.findings.forEach { f ->
            arr.put(JSONObject().apply {
                put("severity", f.severity.label)
                put("kind", f.kind.name)
                put("kindTitle", f.kind.title)
                put("class", f.jvmClassName)
                put("member", f.member)
                put("descriptor", f.descriptor)
                put("jvmAccess", f.jvmAccess.label)
                put("kotlinVisibility", f.kotlinVisibility.label)
                put("evidence", f.evidence)
                put("attack", f.attack)
                put("remediation", f.remediation)
            })
        }
        root.put("findings", arr)
        return root.toString(2)
    }
}
