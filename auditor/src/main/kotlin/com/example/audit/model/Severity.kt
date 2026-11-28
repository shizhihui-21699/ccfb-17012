package com.example.audit.model

/**
 * 风险评级。评级综合三件事:
 *  1. 字节码可达性(直接调用 > 同包调用 > 仅反射)
 *  2. 成员语义敏感度(安全开关/免校验/密钥 高于普通工具方法)
 *  3. 利用成本(知道改写名即可,无需额外条件的排前面)
 */
enum class Severity(val rank: Int, val label: String) {
    CRITICAL(4, "CRITICAL"),
    HIGH(3, "HIGH"),
    MEDIUM(2, "MEDIUM"),
    LOW(1, "LOW"),
}
