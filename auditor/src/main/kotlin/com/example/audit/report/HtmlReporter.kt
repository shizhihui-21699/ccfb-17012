package com.example.audit.report

import com.example.audit.model.AuditReport
import com.example.audit.model.Severity

/**
 * 单文件 HTML 报告:评级卡片 + 可过滤表格。无外部 JS/CSS 依赖,可直接发给评审。
 */
object HtmlReporter {

    fun render(report: AuditReport): String {
        val rows = report.findings.joinToString("\n") { f ->
            val cls = when (f.severity) {
                Severity.CRITICAL -> "crit"
                Severity.HIGH -> "high"
                Severity.MEDIUM -> "med"
                Severity.LOW -> "low"
            }
            """
            <tr class="row $cls" data-sev="${f.severity.label}">
              <td class="sev">$cls</td>
              <td><code>${esc(f.jvmClassName)}.${esc(f.member)}</code>
                  <div class="kind">${esc(f.kind.title)}</div></td>
              <td>${f.kotlinVisibility.label}<br><span class="jvm">JVM: ${f.jvmAccess.label}</span></td>
              <td class="wrap">${esc(f.evidence)}</td>
              <td class="wrap">${esc(f.attack)}</td>
              <td class="wrap">${esc(f.remediation)}</td>
            </tr>
            """.trimIndent()
        }

        return """
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Kotlin 二进制可见性审计报告</title>
<style>
  :root { --bg:#f7f8fa; --fg:#1c2330; --line:#dde2ea; --accent:#2456d6;
          --crit:#b00020; --high:#d84315; --med:#f2a007; --low:#5b6b7f; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#14171d; --fg:#e6e9ef; --line:#2a3140; --accent:#7ea2ff;
            --crit:#ff6b81; --high:#ff9a6c; --med:#ffd166; --low:#9fb0c3; }
  }
  * { box-sizing:border-box; }
  body { margin:0; padding:24px; background:var(--bg); color:var(--fg);
         font:14px/1.55 -apple-system,"Segoe UI",Roboto,"PingFang SC","Microsoft YaHei",sans-serif; }
  h1 { font-size:20px; margin:0 0 4px; }
  .meta { color:var(--low); font-size:13px; word-break:break-all; margin-bottom:18px; }
  .cards { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:18px; }
  .card { flex:1 1 140px; border:1px solid var(--line); border-radius:10px; padding:14px;
          background:transparent; }
  .card .n { font-size:28px; font-weight:700; }
  .card .l { color:var(--low); font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
  .card.crit .n { color:var(--crit); } .card.high .n { color:var(--high); }
  .card.med .n { color:var(--med); } .card.low .n { color:var(--low); }
  .filters { margin-bottom:10px; display:flex; gap:8px; flex-wrap:wrap; }
  .filters button { border:1px solid var(--line); background:transparent; color:var(--fg);
          border-radius:999px; padding:5px 14px; cursor:pointer; font-size:13px; }
  .filters button.active { border-color:var(--accent); color:var(--accent); }
  table { width:100%; border-collapse:collapse; border:1px solid var(--line);
          border-radius:10px; overflow:hidden; }
  th,td { text-align:left; padding:9px 11px; border-bottom:1px solid var(--line);
          vertical-align:top; font-size:13px; }
  th { background:color-mix(in srgb, var(--accent) 9%, transparent); font-weight:600; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .sev { text-transform:uppercase; font-weight:700; white-space:nowrap; }
  .sev.crit, tr.crit .sev { color:var(--crit); } tr.high .sev { color:var(--high); }
  tr.med .sev { color:var(--med); } tr.low .sev { color:var(--low); }
  .kind { color:var(--low); font-size:12px; margin-top:3px; }
  .jvm { color:var(--low); font-size:12px; }
  .wrap { min-width:180px; }
</style>
</head>
<body>
<h1>Kotlin 二进制可见性审计报告</h1>
<div class="meta">目标: ${esc(report.target)} · 类 ${report.classesScanned} · 成员 ${report.membersScanned} · 发现 ${report.findings.size}</div>
<div class="cards">
  <div class="card crit"><div class="n">${report.criticalCount}</div><div class="l">Critical</div></div>
  <div class="card high"><div class="n">${report.highCount}</div><div class="l">High</div></div>
  <div class="card med"><div class="n">${report.mediumCount}</div><div class="l">Medium</div></div>
  <div class="card low"><div class="n">${report.lowCount}</div><div class="l">Low</div></div>
</div>
<div class="filters">
  <button class="active" data-filter="ALL">全部</button>
  <button data-filter="CRITICAL">Critical</button>
  <button data-filter="HIGH">High</button>
  <button data-filter="MEDIUM">Medium</button>
  <button data-filter="LOW">Low</button>
</div>
<table>
<thead><tr><th>评级</th><th>符号 / 类型</th><th>可见性落差</th><th>字节码证据</th><th>攻击方式</th><th>整改建议</th></tr></thead>
<tbody>
$rows
</tbody>
</table>
<script>
  document.querySelectorAll('.filters button').forEach(function(btn){
    btn.addEventListener('click', function(){
      document.querySelectorAll('.filters button').forEach(b=>b.classList.remove('active'));
      btn.classList.add('active');
      var f = btn.dataset.filter;
      document.querySelectorAll('tr.row').forEach(function(r){
        r.style.display = (f === 'ALL' || r.dataset.sev === f) ? '' : 'none';
      });
    });
  });
</script>
</body>
</html>
""".trimIndent()
    }

    private fun esc(s: String): String =
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("\"", "&quot;")
}
