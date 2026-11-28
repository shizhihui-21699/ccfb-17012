# Kotlin 二进制可见性审计与收银 SDK 加固

针对一个真实问题的完整工程化解答:Kotlin 的 `internal`、`private` 顶层函数、默认参数合成方法、
伴生对象常量等**源码层访问控制,在 JVM 字节码层并不成立**。商户侧 Java 代码可以按编译后的
真实符号名直接调用支付 SDK 里本应不可见的签名校验开关和测试免校验通道。

本工程包含四部分:

| 模块 | 作用 |
|------|------|
| `cashdesk-sdk-vuln` | 含全部泄漏模式的脆弱版收银 SDK(复现问题) |
| `cashdesk-sdk-hardened` | 公开 API 完全一致、但攻击面被消除的加固版 |
| `auditor` | 读取 class + Kotlin `@Metadata`,列出"源码不可见但字节码可调用"成员并评级 |
| `verification` | R8 混淆验证 + 公开 API 二进制兼容比对 + 运行时可达性验证 |
| `java-caller` | 商户侧 Java:正常收银代码 + 按改写名直调 internal 的攻击代码 |

## 问题根源:为什么 internal 挡不住 Java

`internal` 是 Kotlin 源码层概念,不映射到任何 JVM 访问标志。编译器只做两件事:

1. 把成员的**名字改写**成带模块后缀(如 `check$cashdesk_sdk_vuln`),但访问标志仍是 `public`;
2. 在 `@Metadata` 注解里记录"它本来是 internal"。

Java 不读 Kotlin 元数据,只看 class 文件里的 `ACC_PUBLIC`。于是 `javap` 就能读出全部真实符号,
商户代码 `Class.forName(...).getDeclaredMethod("check\$cashdesk_sdk_vuln", ...)` 直接调用成功。
名称改写是**混淆,不是访问控制**。

同类问题还包括:

- **私有顶层函数 + 默认参数**:生成的 `xxx$default` 合成方法可能是包级私有甚至 public;
- **伴生对象 / object 的 `const`**:在宿主类生成 `public static final` 字段,常量还会被内联进调用方;
- **`@PublishedApi`**:为让 `inline` 函数内联,强制把 internal 成员提升为字节码 public;
- **`@JvmSynthetic`**:只在 Java 编译期隐藏,反射 `getDeclaredMethod` 照常可调;
- **可变静态安全开关**:`public static boolean` 可被外部 `putstatic` 直接改写。

可用 `javap -p` 在脆弱版产物上直接观察这些标志,见下文。

## 快速开始

```bash
export JAVA_HOME=/opt/homebrew/opt/openjdk@21   # 任意 JDK 17+
./run-demo.sh
```

脚本依次执行:编译 → 审计脆弱版 → 审计加固版 → R8 混淆 → ABI/可达性验证 → 商户攻击对比。

单独运行审计器:

```bash
./gradlew :auditor:installDist
auditor/build/install/auditor/bin/auditor \
    cashdesk-sdk-vuln/build/classes/kotlin/main \
    --html reports/audit-vuln.html --json reports/audit-vuln.json \
    --fail-on HIGH      # 达到 HIGH 及以上则退出码非 0,可接 CI 门禁
```

## 审计器设计

数据流:**ASM 读字节码事实 → kotlinx-metadata 反编译 `@Metadata` 还原源码可见性 → 规则引擎比对落差并评级**。

- **事实来源是 JVM 访问标志**,元数据只用于解释源码意图;两者落差即泄漏。
- 评级综合字节码可达性(直接调用 > 同包 > 仅反射)、语义敏感度、利用成本。

| 评级 | 含义 |
|------|------|
| CRITICAL | 无需前置条件即可直接调用,且作用于安全开关/免校验/密钥 |
| HIGH | 可直接调用的受限声明,语义敏感 |
| MEDIUM | 需同包名/反射等额外条件,或仅编译期隐藏(`@JvmSynthetic`) |
| LOW | 信息性(反射可达的 private、无元数据公开类) |

检测的规则见 [`RuleEngine.kt`](auditor/src/main/kotlin/com/example/audit/engine/RuleEngine.kt),
覆盖 `INTERNAL_TO_PUBLIC`、`SYNTHETIC_DEFAULT_ACCESSOR`、`PUBLISHED_API_PROMOTION`、
`COMPANION_CONSTANT_LEAK`、`JVM_SYNTHETIC_ONLY`、`PACKAGE_PRIVATE_ESCAPE`、
`MUTABLE_SENSITIVE_STATE`、`REFLECTION_REACHABLE_PRIVATE` 等。

> 实现注记:`kotlinx-metadata-jvm` 的 `Attributes`/`JvmExtensionsKt` 等 file-facade 类在新版
> Kotlin 编译器下无法作为 Kotlin 符号导入,但其 Java 静态 API 正常,因此元数据调用收敛在
> [`MetadataBridge.java`](auditor/src/main/java/com/example/audit/metadata/MetadataBridge.java)。

## 实测结果

三个阶段的审计计数(同一套规则):

| 产物 | 类 | 成员 | CRITICAL | HIGH | MEDIUM | LOW |
|------|----|------|----------|------|--------|-----|
| 脆弱版(源码态) | 10 | 82 | 4 | 18 | 2 | 6 |
| 加固版(源码态) | 7 | 70 | 2 | 0 | 0 | 9 |
| 加固版 + R8 | 6 | 57 | **0** | **0** | **0** | 2 |

剩余 2 个 LOW 都是可接受项:公开数据模型的合法私有字段、R8 重命名后的内部类(原名已消失)。

攻击演示的运行时对比:

- **脆弱版**:4 条内部入口全部 `[OPEN]`——关开关、读密钥、走免校验、调 `$default` 均成功;
- **加固版 / 混淆版**:全部 `[BLOCKED]`(`ClassNotFoundException` / `NoSuchFieldException`);
- **公开 API** 在三个版本上行为完全一致,同一份已编译的商户 Java 代码可直接跑在混淆 jar 上。

## 加固手法(外部真正不可达)

源码层([`cashdesk-sdk-hardened`](cashdesk-sdk-hardened/src/main/kotlin)):

1. **删除运行时可变门控**——不存在可被 `putstatic` 关闭的静态布尔;测试旁路移到 test 源码集,不进发布产物;
2. **物理移除测试通道类**(`InternalTestHooks`)和硬编码密钥;密钥改为构造时注入、只以方法参数短暂存在;
3. **实现细节下沉为 private**,去掉默认参数以消除 `$default` 合成方法,不使用 `@PublishedApi` 暴露敏感逻辑;
4. `@JvmSynthetic` 不再被当作安全边界。

构建层([`verification/rules/cashdesk.pro`](verification/rules/cashdesk.pro)):

- `-keep` **只**保留五个公开合同类的全部成员(覆盖 object 的 `INSTANCE`、伴生 `Companion` 字段、
  data class 的 `copy/componentN`、const、`@JvmStatic`),其余一律不保留;
- `-allowaccessmodification` 让 R8 真正收紧访问标志并重命名内部类(如 `SignGate` → `internal.a`);
- 兼容性由 [`ApiCompatibilityChecker`](verification/src/main/kotlin/com/example/verify/ApiCompatibilityChecker.kt)
  逐符号比对(45 个公开符号零差异),而非靠人工保证。

## 关键教训

- **名称改写 ≠ 访问控制**。`internal`/`@JvmSynthetic` 只能挡住 Kotlin/Java 的编译期引用,挡不住反射和按名直调。
- 真正的边界是:**发布产物里不存在该入口**,或其 JVM 访问标志确实不可达,再配合 R8 重命名/裁剪。
- 安全开关、测试夹具、密钥**不应出现在发布 class 中**;能被删掉的东西才是真正不可达的。
- 混淆规则必须把公开 ABI 当作整体保留,并用自动化二进制比对验证,否则极易在"加固"中误伤 `copy()`、
  伴生字段等 Java 调用方实际依赖的符号。
