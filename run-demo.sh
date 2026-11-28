#!/usr/bin/env bash
# ============================================================================
# 一键复现:审计脆弱版 -> 构建加固版 -> R8 混淆 -> 兼容性/可达性验证 -> 攻击对比
# 用法: ./run-demo.sh
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@21}"
GRADLE="./gradlew"

echo "########## 0. 编译全部模块 ##########"
$GRADLE :cashdesk-sdk-vuln:jar :cashdesk-sdk-hardened:jar :auditor:installDist :verification:installDist :java-caller:compileJava -q

AUDITOR="auditor/build/install/auditor/bin/auditor"
VERIFIER="verification/build/install/verification/bin/verification"
STDLIB=$(find "$HOME/.gradle/caches/modules-2/files-2.1/org.jetbrains.kotlin/kotlin-stdlib" -name 'kotlin-stdlib-2.1.20.jar' | head -1)
ANNO=$(find "$HOME/.gradle/caches/modules-2/files-2.1/org.jetbrains/annotations" -name 'annotations-13.0.jar' | head -1)
mkdir -p reports build/verify-work

echo; echo "########## 1. 审计脆弱版 SDK(预期大量 CRITICAL/HIGH)##########"
$AUDITOR cashdesk-sdk-vuln/build/classes/kotlin/main \
  --html reports/audit-vuln.html --json reports/audit-vuln.json || true

echo; echo "########## 2. 审计加固版 SDK(R8 之前,源码层收口)##########"
$AUDITOR cashdesk-sdk-hardened/build/classes/kotlin/main \
  --html reports/audit-hardened.html --json reports/audit-hardened.json || true

echo; echo "########## 3. R8 混淆 + ABI 兼容 + 运行时可达性 ##########"
$VERIFIER \
  "$PWD/cashdesk-sdk-hardened/build/libs/cashdesk-sdk-hardened-1.0.0.jar" \
  "$PWD/verification/rules/cashdesk.pro" \
  "$PWD/build/verify-work" \
  "$PWD/reports" \
  "$STDLIB" "$ANNO"

echo; echo "########## 4a. 商户 Java 攻击演示:脆弱版(预期攻击成功)##########"
set +e
$GRADLE :java-caller:runAgainstVuln -q 2>&1 | grep -E '\[OPEN\]|\[BLOCKED\]|结论'
set -e
echo "(出现 [OPEN] 即证明脆弱版存在可被商户直接调用的内部入口)"

echo; echo "########## 4b. 商户 Java 攻击演示:加固版(预期全部阻断)##########"
$GRADLE :java-caller:runAgainstHardened -q 2>&1 | grep -E '\[OPEN\]|\[BLOCKED\]|结论'

echo; echo "########## 5. 同一份商户代码直接跑在混淆 jar 上 ##########"
$JAVA_HOME/bin/java -cp \
  "$PWD/build/verify-work/sdk-obfuscated.jar:$STDLIB:$PWD/java-caller/build/classes/java/main" \
  com.merchant.shop.AttackDemo | grep -E '\[OPEN\]|\[BLOCKED\]|结论'

echo; echo "全部完成。报告见 reports/ 目录。"
