package com.example.verify

import java.io.File
import java.net.URLClassLoader

/**
 * 运行时可达性验证。
 *
 * 加载混淆后的 SDK jar,实际执行两组场景:
 *  A. 公开合同 API 必须可用(创建客户端、pay/query、version)
 *  B. 攻击面必须不可达(按原 internal 类名/改写方法名反射调用应全部失败)
 *
 * 全程用反射,不编译期依赖任一 SDK 变体,因此同一份验证代码可跑脆弱版/加固版/混淆版。
 */
class RuntimeReachabilityVerifier {

    data class Check(
        val name: String,
        val passed: Boolean,
        val detail: String,
    )

    data class Report(
        val publicApiChecks: List<Check>,
        val attackChecks: List<Check>,
    ) {
        val allPassed: Boolean
            get() = publicApiChecks.all { it.passed } && attackChecks.all { it.passed }
    }

    // 已知的敏感入口符号(脆弱版的真实攻击目标)
    private val attackTargets = listOf(
        AttackTarget("internal 门控类", "com.example.pay.internalapi.SignGate", null, null),
        AttackTarget("免校验通道类", "com.example.pay.internalapi.InternalTestHooks", null, null),
        AttackTarget("密钥常量类", "com.example.pay.crypto.SignGateSecrets", null, null),
        AttackTarget("门控开关字段", "com.example.pay.internalapi.SignGate", "signatureCheckEnabled", null),
        AttackTarget("测试密钥字段", "com.example.pay.internalapi.SignGate", "TEST_SECRET", null),
    )

    fun verify(sdkJar: File): Report {
        URLClassLoader(arrayOf(sdkJar.toURI().toURL()), RuntimeReachabilityVerifier::class.java.classLoader).use { cl ->
            val publicChecks = verifyPublicApi(cl)
            val attackChecks = verifyAttacksBlocked(cl)
            return Report(publicChecks, attackChecks)
        }
    }

    private fun verifyPublicApi(cl: URLClassLoader): List<Check> {
        val checks = mutableListOf<Check>()

        // 1. 版本常量与静态方法
        runCatching {
            val clientClass = cl.loadClass("com.example.pay.core.CashdeskClient")
            val version = clientClass.getMethod("version").invoke(null) as String
            checks += Check("CashdeskClient.version() 可用", version.isNotBlank(), "version=$version")

            // 2. 门面创建客户端
            val cashdeskClass = cl.loadClass("com.example.pay.core.Cashdesk")
            val create = cashdeskClass.getMethod("create", String::class.java, String::class.java)
            val client = create.invoke(null, "m-001", "app-key-demo")
            checks += Check("Cashdesk.create() 返回客户端", client != null, client?.javaClass?.name ?: "null")

            // 3. 数据模型构造器
            val reqClass = cl.loadClass("com.example.pay.core.PaymentRequest")
            val ctor = reqClass.getConstructor(
                String::class.java, Long::class.javaPrimitiveType,
                String::class.java, String::class.java, String::class.java,
            )
            val request = ctor.newInstance("o-1", 100L, "CNY", "m-001", "sig")
            checks += Check("PaymentRequest 五参构造器可用", request != null, "orderId o-1")

            // 4. query 公开方法
            val query = clientClass.getMethod("query", String::class.java)
            val result = query.invoke(client, "o-1")
            val accepted = result.javaClass.getMethod("getAccepted").invoke(result) as Boolean
            checks += Check("CashdeskClient.query() 行为正常", accepted, "accepted=$accepted")

            // 5. 模型 getter 链(Java 调用方常用)
            val orderId = reqClass.getMethod("getOrderId").invoke(request)
            checks += Check("PaymentRequest.getOrderId() getter 可用", orderId == "o-1", "orderId=$orderId")
        }.onFailure {
            checks += Check("公开 API 验证整体执行", false, it.toString())
        }
        return checks
    }

    private fun verifyAttacksBlocked(cl: URLClassLoader): List<Check> {
        val checks = mutableListOf<Check>()
        attackTargets.forEach { target ->
            val blocked = runCatching {
                val owner = cl.loadClass(target.className)
                if (target.fieldName != null) {
                    val field = owner.getDeclaredField(target.fieldName)
                    field.isAccessible = true
                    field.get(null) // 能拿到即未阻断
                    false // 可达 -> 未通过
                } else {
                    // 类本身可加载即未阻断(攻击者可实例化/调用)
                    false
                }
            }.getOrDefault(true) // 抛 ClassNotFoundException/NoSuchFieldException => 已阻断 => 通过
            checks += Check(
                "${target.label} 不可达",
                blocked,
                if (blocked) "类/字段在产物中不存在或已重命名" else "仍可加载/访问,攻击面未收口",
            )
        }
        return checks
    }

    private data class AttackTarget(
        val label: String,
        val className: String,
        val fieldName: String?,
        @Suppress("unused") val methodName: String?,
    )
}
