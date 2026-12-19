# -*- coding: utf-8 -*-
"""漏洞扫描报告 MCP 服务器（纯 Python 标准库实现）。

提供三个工具：
  - analyze_findings  分析 vulnscan full_scan 结果，输出风险评分与优先级
  - generate_report   生成中文 Markdown 与单文件 HTML 报告
  - render_html       将任意 Markdown 渲染为单文件 HTML

传输：stdio，换行分隔 JSON-RPC，同时兼容 LSP Content-Length 帧。
stdout 只输出协议消息，日志一律写 stderr。
"""

import datetime
import html
import json
import os
import re
import sys

VERSION = "1.0.0"
SERVER_NAME = "report-mcp"
DEFAULT_PROTOCOL = "2024-11-05"

SEVERITY_ORDER = ("high", "medium", "low", "info")
SEVERITY_WEIGHT = {"high": 40, "medium": 15, "low": 5, "info": 1}
SEVERITY_LABEL = {"high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
SEVERITY_CSS = {"high": "sev-high", "medium": "sev-medium", "low": "sev-low", "info": "sev-info"}
SEVERITY_ALIAS = {
    "critical": "high", "severe": "high", "严重": "high", "高危": "high", "高": "high",
    "moderate": "medium", "中危": "medium", "中": "medium",
    "低危": "low", "低": "low",
    "informational": "info", "information": "info", "信息": "info", "提示": "info", "无": "info",
}

_OK_STATUS = {"ok", "success", "succeeded", "completed", "done", "finished", "pass", "passed"}
_FAIL_STATUS = {"fail", "failed", "error", "timeout", "timed_out", "blocked", "exception"}


def log(message):
    """日志统一写 stderr，避免污染 stdio 协议通道。"""
    try:
        sys.stderr.write("[report-mcp] %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 协议层：读取 / 写出 JSON-RPC 消息
# ---------------------------------------------------------------------------

def _read_message(stream):
    """读取一条消息，返回 (文本, 是否为 Content-Length 帧)，EOF 返回 None。"""
    while True:
        raw = stream.readline()
        if not raw:
            return None
        if isinstance(raw, bytes):
            line = raw.decode("utf-8", "replace")
        else:
            line = raw
        text = line.strip()
        if not text:
            continue
        matched = re.match(r"(?i)^content-length\s*:\s*(\d+)\s*$", text)
        if matched:
            length = int(matched.group(1))
            # 跳过其余头部，直到空行
            while True:
                header = stream.readline()
                if not header:
                    return None
                if isinstance(header, bytes):
                    header = header.decode("utf-8", "replace")
                if not header.strip():
                    break
            body = stream.read(length)
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            return body, True
        if ":" in text and not text.startswith("{"):
            # 其它 LSP 头（Content-Type 等）忽略
            continue
        return text, False


def _write_message(payload, framed=False):
    """按入站帧格式回写消息。"""
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    out = sys.stdout.buffer
    if framed:
        out.write(b"Content-Length: " + str(len(data)).encode("ascii") + b"\r\n\r\n" + data)
    else:
        out.write(data + b"\n")
    out.flush()


# ---------------------------------------------------------------------------
# 通用取值工具
# ---------------------------------------------------------------------------

def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _as_list(value):
    return value if isinstance(value, list) else []


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    try:
        return json.dumps(value, ensure_ascii=False)
    except Exception:
        return str(value)


def _as_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _normalize_severity(value):
    key = _as_text(value).strip().lower()
    if key in SEVERITY_WEIGHT:
        return key
    return SEVERITY_ALIAS.get(key, "info")


def _normalize_findings(scan):
    """把任意 findings 列表规整为固定字段结构。"""
    result = []
    for item in _as_list(scan.get("findings")):
        if isinstance(item, dict):
            result.append({
                "severity": _normalize_severity(item.get("severity")),
                "category": _as_text(item.get("category")).strip(),
                "title": _as_text(item.get("title")).strip() or "未命名发现",
                "detail": _as_text(item.get("detail")).strip(),
                "evidence": _as_text(item.get("evidence")).strip(),
            })
        else:
            text = _as_text(item).strip()
            result.append({
                "severity": "info",
                "category": "",
                "title": text or "未命名发现",
                "detail": "",
                "evidence": "",
            })
    return result


def _normalize_steps(scan):
    """规整 steps，输出 (步骤列表, 成功数, 失败数, 跳过数)。支持 dict 与 list 两种形态。"""
    steps = []
    ok = 0
    failed = 0
    skipped = 0
    raw_steps = scan.get("steps")
    if isinstance(raw_steps, dict):
        # vulnscan 的 full_scan 返回 {"http_probe": "ok", "dir_scan": "failed: ..."}
        items = []
        for step_name, step_value in raw_steps.items():
            if isinstance(step_value, dict):
                entry = dict(step_value)
                entry["step"] = step_name
                items.append(entry)
            else:
                items.append({"step": step_name, "status": step_value})
    else:
        items = _as_list(raw_steps)
    for pos, item in enumerate(items, 1):
        if isinstance(item, dict):
            name = (_as_text(item.get("step")).strip() or _as_text(item.get("name")).strip()
                    or _as_text(item.get("tool")).strip() or "步骤 %d" % pos)
            raw_status = _as_text(item.get("status")).strip()
            message = _as_text(item.get("message")).strip()
            data = item.get("result") if "result" in item else item.get("data")
        else:
            name = "步骤 %d" % pos
            raw_status = _as_text(item).strip()
            message = ""
            data = None
        status = raw_status.lower() or "unknown"
        if not message and ":" in raw_status:
            # "failed: 原因" / "skipped: 原因" 拆出状态与备注，便于报告分别展示
            head, tail = raw_status.split(":", 1)
            status, message = head.strip().lower(), tail.strip()
        status_key = status.split(":", 1)[0].strip()
        if status_key in _OK_STATUS:
            ok += 1
        elif status_key in _FAIL_STATUS:
            failed += 1
        elif status_key in ("skipped", "skip", "跳过"):
            skipped += 1
        steps.append({"step": name, "status": status, "message": message, "data": data})
    return steps, ok, failed, skipped


# ---------------------------------------------------------------------------
# 修复建议映射
# ---------------------------------------------------------------------------

_REMEDIATION_RULES = (
    (("xss", "跨站脚本", "cross-site scripting", "cross site scripting", "反射型", "存储型", "dom 型"),
     "对全部外部输入执行上下文感知的输出编码（HTML 文本、属性、JavaScript、URL 分别处理），"
     "禁止用 innerHTML 拼接用户数据；同时启用内容安全策略（CSP），并为会话 Cookie 设置 HttpOnly 与 SameSite。"),
    (("sqli", "sql 注入", "sql注入", "sql injection", "injection", "union", "blind", "注入点"),
     "改用参数化查询（预编译语句）彻底隔离数据与 SQL 结构，禁止字符串拼接 SQL；"
     "数据库账号按最小权限授权，统一降级错误回显，必要时在 WAF 侧增加注入特征拦截。"),
    (("dir_scan", "目录", "敏感文件", "备份", "backup", ".git", ".svn", "路径遍历", "path traversal"),
     "清理服务器上的备份包、源码仓库与临时文件，禁止通过 Web 访问 .git/.svn/*.bak/*.zip 等资源；"
     "对目录列表统一关闭并返回 404，确需暴露的入口追加鉴权与访问审计。"),
    (("cookie", "jsessionid", "会话"),
     "为会话 Cookie 补齐 Secure、HttpOnly 与 SameSite=Lax/Strict 属性，全站强制 HTTPS；"
     "避免在 Cookie 中存放敏感信息，并设置合理的过期时间与路径范围。"),
    (("http_probe", "http", "响应头", "header", "banner", "指纹", "信息泄露", "probe"),
     "精简 Server、X-Powered-By 等指纹响应头，补齐 Content-Security-Policy、X-Content-Type-Options、"
     "X-Frame-Options、Referrer-Policy 与 Strict-Transport-Security；关闭调试页面和默认示例页。"),
    (("port_scan", "端口", "服务版本", "service", "开放端口"),
     "关闭非必要端口与对应服务，管理端口仅对可信网段开放并启用防火墙白名单；"
     "将服务组件升级到受支持的安全版本，定期复查端口暴露面。"),
    (("cors", "跨域"),
     "禁止使用通配符 Access-Control-Allow-Origin，按来源白名单校验，并限制 Allow-Credentials 的使用范围。"),
    (("csrf", "跨站请求伪造"),
     "为状态变更接口引入 CSRF Token 或 SameSite Cookie 校验，同时校验 Origin/Referer 头。"),
)

_GENERIC_REMEDIATION = ("结合该发现的证据在测试环境复现问题，按最小改动原则完成整改并补充回归用例；"
                        "修复后在预发布环境复测确认风险已消除，并纳入定期扫描跟踪。")


def _remediation_for(finding):
    haystack = " ".join((
        _as_text(finding.get("category")),
        _as_text(finding.get("title")),
        _as_text(finding.get("detail")),
    )).lower()
    for keywords, advice in _REMEDIATION_RULES:
        for keyword in keywords:
            if keyword in haystack:
                return advice
    return _GENERIC_REMEDIATION


def _risk_level(score):
    if score >= 75:
        return "严重"
    if score >= 50:
        return "高"
    if score >= 25:
        return "中"
    if score >= 1:
        return "低"
    return "信息"


# ---------------------------------------------------------------------------
# 工具 1：analyze_findings
# ---------------------------------------------------------------------------

def _build_highlights(counts, total, score, level, prioritized, by_category,
                      steps_ok, steps_failed, steps_skipped=0):
    """生成 3-5 条中文关键结论。"""
    highlights = []
    if total <= 0:
        highlights.append("本次扫描未发现安全问题，共执行 %d 个步骤（失败 %d 个，跳过 %d 个）。"
                          % (steps_ok, steps_failed, steps_skipped))
        highlights.append("建议保持定期扫描，并对核心业务接口补充人工逻辑漏洞复核。")
        highlights.append("如目标近期有上线变更，可在变更完成后安排一次复扫以确认风险态势。")
        return highlights[:5]

    highlights.append("本次共发现 %d 个问题：高危 %d、中危 %d、低危 %d、信息 %d，整体风险评级为「%s」（%d/100）。"
                      % (total, counts["high"], counts["medium"], counts["low"], counts["info"], level, score))
    top = prioritized[0]
    highlights.append("首要处置项为「%s」（%s，类别 %s），建议优先安排修复并复测。"
                      % (top["title"], SEVERITY_LABEL[top["severity"]], top["category"] or "未分类"))
    if by_category:
        top_cat, top_cat_num = max(by_category.items(), key=lambda kv: kv[1])
        highlights.append("问题最集中的类别是 %s（%d 条），可优先按类别制定批量整改方案。" % (top_cat, top_cat_num))
    if steps_failed:
        highlights.append("扫描过程中有 %d 个步骤失败，结论可能不完整，建议排查失败步骤后重新扫描。" % steps_failed)
    elif steps_skipped:
        highlights.append("%d 个步骤因缺少可测点被跳过（如 URL 无查询参数），相关结论仅代表已执行步骤。"
                          % steps_skipped)
    else:
        highlights.append("扫描步骤全部执行成功（共 %d 个），本次结果可直接作为整改依据。" % steps_ok)
    poc_count = sum(1 for f in prioritized if f["severity"] in ("high", "medium") and f["evidence"])
    if poc_count:
        highlights.append("其中 %d 个高危/中危问题附带可复现证据，建议保留为修复验收的对照样例。" % poc_count)
    return highlights[:5]


def analyze_findings(scan_result):
    """分析扫描结果，返回风险评分、优先级列表、关键结论与统计信息。"""
    scan = _as_dict(scan_result)
    findings = _normalize_findings(scan)
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    by_category = {}

    for finding in findings:
        counts[finding["severity"]] += 1
        category = finding["category"] or "未分类"
        by_category[category] = by_category.get(category, 0) + 1

    total = len(findings)
    if total == 0:
        # findings 为空时，允许沿用客户端声明的统计（仅用于总览展示）
        declared = _as_dict(scan.get("severity_counts"))
        declared_total = 0
        for severity in SEVERITY_ORDER:
            number = max(0, _as_int(declared.get(severity), 0))
            counts[severity] = number
            declared_total += number
        total = max(0, _as_int(scan.get("total_findings"), 0))
        if total == 0:
            total = declared_total

    score = 0
    for severity in SEVERITY_ORDER:
        score += counts[severity] * SEVERITY_WEIGHT[severity]
    score = min(100, max(0, score))
    level = _risk_level(score)

    ranked_indexes = sorted(range(len(findings)), key=lambda i: SEVERITY_ORDER.index(findings[i]["severity"]))
    prioritized = []
    for position, source_index in enumerate(ranked_indexes, 1):
        finding = dict(findings[source_index])
        finding["index"] = position
        finding["original_index"] = source_index + 1
        finding["remediation"] = _remediation_for(finding)
        prioritized.append(finding)

    steps, steps_ok, steps_failed, steps_skipped = _normalize_steps(scan)
    highlights = _build_highlights(counts, total, score, level, prioritized, by_category,
                                   steps_ok, steps_failed, steps_skipped)

    return {
        "target": _as_text(scan.get("target")).strip(),
        "total": total,
        "counts": counts,
        "risk_score": score,
        "risk_level": level,
        "prioritized": prioritized,
        "highlights": highlights,
        "stats": {
            "by_category": by_category,
            "steps_ok": steps_ok,
            "steps_failed": steps_failed,
            "steps_skipped": steps_skipped,
            "steps_total": len(steps),
        },
    }


# ---------------------------------------------------------------------------
# 报告公共辅助
# ---------------------------------------------------------------------------

def _fmt_time(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _status_label(status):
    text = _as_text(status).strip().lower()
    key = text.split(":", 1)[0].strip()
    if key in _OK_STATUS:
        return "成功"
    if key in _FAIL_STATUS:
        return "失败"
    if key in ("skipped", "skip", "跳过"):
        return "跳过"
    return text or "未知"


def _md_cell(value):
    """表格单元格转义，避免竖线与换行破坏表格结构。"""
    text = _as_text(value).replace("\r", " ")
    return text.replace("|", "\\|").replace("\n", "<br>")


def _md_fence(text, lang="text"):
    """生成 Markdown 代码块，自动加长围栏避免内容冲突。"""
    content = _as_text(text).strip() or "（无内容）"
    fence = "```"
    while fence in content:
        fence += "`"
    return "%s%s\n%s\n%s" % (fence, lang, content, fence)


def _is_poc_finding(finding):
    haystack = ("%s %s" % (_as_text(finding.get("category")), _as_text(finding.get("title")))).lower()
    return ("xss" in haystack or "跨站" in haystack or "sqli" in haystack
            or "sql" in haystack or "注入" in haystack)


# ---------------------------------------------------------------------------
# 工具 2 之一：Markdown 报告
# ---------------------------------------------------------------------------

def _build_markdown(scan, analysis, title, now):
    scan = _as_dict(scan)
    analysis = _as_dict(analysis)
    counts = _as_dict(analysis.get("counts"))
    prioritized = _as_list(analysis.get("prioritized"))
    stats = _as_dict(analysis.get("stats"))
    target = _as_text(analysis.get("target")) or _as_text(scan.get("target")) or "未提供"
    score = _as_int(analysis.get("risk_score"))
    level = _as_text(analysis.get("risk_level")) or "信息"
    total = _as_int(analysis.get("total"))
    steps, steps_ok, steps_failed, steps_skipped = _normalize_steps(scan)

    lines = []
    add = lines.append
    add("# %s" % (_as_text(title) or "漏洞扫描报告"))
    add("")
    add("> 由 report-mcp v%s 自动生成 · 生成时间：%s · 目标：`%s`" % (VERSION, _fmt_time(now), target))
    add("")

    add("## 一、扫描概况")
    add("")
    add("| 项目 | 内容 |")
    add("| --- | --- |")
    add("| 扫描目标 | %s |" % _md_cell(target))
    add("| 扫描时间 | %s |" % _fmt_time(now))
    add("| 发现总数 | %d |" % total)
    add("| 风险评分 | %d / 100 |" % score)
    add("| 风险等级 | %s |" % _md_cell(level))
    add("| 步骤情况 | 成功 %d 个 / 失败 %d 个 / 跳过 %d 个 / 共 %d 个 |"
        % (steps_ok, steps_failed, steps_skipped, len(steps)))
    add("")

    add("## 二、风险总览")
    add("")
    add("| 严重度 | 数量 | 权重 | 加权小计 |")
    add("| --- | --- | --- | --- |")
    for severity in SEVERITY_ORDER:
        number = _as_int(counts.get(severity))
        add("| %s | %d | %d | %d |" % (SEVERITY_LABEL[severity], number,
                                        SEVERITY_WEIGHT[severity], number * SEVERITY_WEIGHT[severity]))
    add("| **合计** | **%d** | - | **%d** |" % (total, score))
    add("")

    add("## 三、扫描步骤状态")
    add("")
    if steps:
        add("| 序号 | 步骤 | 状态 | 备注 |")
        add("| --- | --- | --- | --- |")
        for pos, step in enumerate(steps, 1):
            add("| %d | %s | %s | %s |" % (pos, _md_cell(step["step"]),
                                            _md_cell(_status_label(step["status"])),
                                            _md_cell(step["message"]) or "-"))
    else:
        add("本次结果未提供步骤信息。")
    add("")

    add("## 四、关键结论")
    add("")
    highlights = _as_list(analysis.get("highlights"))
    if highlights:
        for item in highlights:
            add("- %s" % _as_text(item))
    else:
        add("- 暂无分析结论。")
    add("")

    add("## 五、发现清单（按严重度排序）")
    add("")
    if prioritized:
        add("| 序号 | 严重度 | 类别 | 标题 |")
        add("| --- | --- | --- | --- |")
        for finding in prioritized:
            add("| %d | **[%s]** | %s | %s |" % (
                _as_int(finding.get("index")),
                SEVERITY_LABEL.get(_as_text(finding.get("severity")), "信息"),
                _md_cell(finding.get("category") or "未分类"),
                _md_cell(finding.get("title")),
            ))
        add("")
        for finding in prioritized:
            severity = _as_text(finding.get("severity")) or "info"
            add("### %d. **[%s]** %s" % (_as_int(finding.get("index")),
                                          SEVERITY_LABEL.get(severity, "信息"),
                                          _as_text(finding.get("title")) or "未命名发现"))
            add("")
            add("- 严重度：%s" % SEVERITY_LABEL.get(severity, "信息"))
            add("- 类别：`%s`" % (_as_text(finding.get("category")) or "未分类"))
            add("- 详情：%s" % (_as_text(finding.get("detail")) or "无补充说明"))
            evidence = _as_text(finding.get("evidence"))
            if evidence:
                add("- 证据：")
                add("")
                add(_md_fence(evidence, "text"))
                add("")
            add("- 修复建议：%s" % (_as_text(finding.get("remediation")) or _GENERIC_REMEDIATION))
            add("")
    else:
        add("本次扫描未发现安全问题。")
        add("")

    add("## 六、PoC 证据（XSS / SQLi）")
    add("")
    poc_findings = [f for f in prioritized if _is_poc_finding(f)]
    if poc_findings:
        for finding in poc_findings:
            add("### %s（%s）" % (_as_text(finding.get("title")) or "未命名发现",
                                 SEVERITY_LABEL.get(_as_text(finding.get("severity")), "信息")))
            add("")
            add(_md_fence(_as_text(finding.get("evidence")) or "（该发现未提供可复现证据）", "http"))
            add("")
    else:
        add("本次结果中未包含 XSS / SQLi 类问题，暂无 PoC 证据。")
        add("")

    add("## 七、修复建议")
    add("")
    if prioritized:
        add("| 序号 | 问题 | 修复建议 |")
        add("| --- | --- | --- |")
        for finding in prioritized:
            add("| %d | %s | %s |" % (_as_int(finding.get("index")),
                                       _md_cell(finding.get("title")),
                                       _md_cell(finding.get("remediation") or _GENERIC_REMEDIATION)))
    else:
        add("暂无需要修复的问题，建议保持定期扫描。")
    add("")

    add("## 附录：原始步骤状态")
    add("")
    if steps:
        add(_md_fence(json.dumps(steps, ensure_ascii=False, indent=2), "json"))
    else:
        add("（无步骤数据）")
    add("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 工具 2 之二：单文件 HTML 报告
# ---------------------------------------------------------------------------

REPORT_CSS = """
:root{
  color-scheme:dark;
  --bg:#050a14;--panel:#0c1729;--panel-2:#101f38;--border:rgba(120,160,220,.18);
  --text:#e8eefb;--muted:#93a4c2;--accent:#3d7dff;
  --high:#ff4d5e;--medium:#ff9f43;--low:#ffd166;--info:#4da3ff;--ok:#2ecc8f;
  --shadow:0 18px 44px rgba(0,0,0,.5);
}
*{box-sizing:border-box;}
html,body{margin:0;padding:0;}
body{
  background:
    radial-gradient(1100px 620px at 10% -10%,rgba(61,125,255,.20),transparent 62%),
    radial-gradient(900px 520px at 92% 0%,rgba(255,77,94,.10),transparent 60%),
    var(--bg);
  color:var(--text);line-height:1.65;font-size:15px;
  font-family:"Segoe UI","PingFang SC","Microsoft YaHei","Hiragino Sans GB",system-ui,-apple-system,sans-serif;
  -webkit-font-smoothing:antialiased;
}
code,pre{font-family:Consolas,"Cascadia Mono","SFMono-Regular",Menlo,monospace;}
.page{max-width:1120px;margin:0 auto;padding:46px 24px 60px;}
.hero{
  display:flex;gap:28px;align-items:stretch;justify-content:space-between;flex-wrap:wrap;
  padding:30px;border:1px solid var(--border);border-radius:20px;
  background:linear-gradient(135deg,rgba(16,31,56,.96),rgba(7,13,26,.96));
  box-shadow:var(--shadow);position:relative;overflow:hidden;
}
.hero::after{content:"";position:absolute;inset:0;pointer-events:none;
  background:radial-gradient(620px 220px at 92% -30%,rgba(61,125,255,.28),transparent 70%);}
.hero-main{flex:1 1 420px;min-width:260px;position:relative;z-index:1;}
.kicker{display:inline-block;font-size:11px;letter-spacing:.24em;color:var(--accent);
  border:1px solid rgba(61,125,255,.35);border-radius:999px;padding:4px 12px;margin-bottom:14px;
  background:rgba(61,125,255,.08);}
.hero h1{margin:0 0 10px;font-size:clamp(23px,3vw,32px);line-height:1.25;letter-spacing:.01em;}
.hero .target{margin:0 0 8px;color:var(--muted);font-size:14px;word-break:break-all;}
.hero .target code{color:#bcd3ff;background:rgba(61,125,255,.12);border:1px solid rgba(61,125,255,.22);
  border-radius:6px;padding:2px 7px;}
.hero .meta{margin:0;color:#7d8eab;font-size:12.5px;}
.score{
  position:relative;z-index:1;flex:0 0 176px;display:flex;flex-direction:column;
  align-items:center;justify-content:center;gap:2px;padding:22px 18px;border-radius:16px;
  border:1px solid var(--border);background:rgba(6,12,24,.75);
}
.score .num{font-size:52px;font-weight:800;line-height:1;letter-spacing:-.02em;}
.score .lvl{font-size:15px;font-weight:700;letter-spacing:.12em;}
.score .cap{font-size:11px;color:var(--muted);letter-spacing:.18em;}
.lv-critical .num,.lv-critical .lvl{color:var(--high);}
.lv-high .num,.lv-high .lvl{color:#ff8a4c;}
.lv-mid .num,.lv-mid .lvl{color:var(--medium);}
.lv-low .num,.lv-low .lvl{color:var(--low);}
.lv-info .num,.lv-info .lvl{color:var(--info);}
.stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:14px;margin-top:22px;}
.stat{border:1px solid var(--border);border-radius:14px;padding:16px 18px;background:var(--panel);
  position:relative;overflow:hidden;}
.stat::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--accent);opacity:.6;}
.stat b{display:block;font-size:28px;line-height:1.15;font-weight:750;}
.stat span{font-size:12px;color:var(--muted);letter-spacing:.08em;}
.stat.s-high::before{background:var(--high);} .stat.s-high b{color:var(--high);}
.stat.s-medium::before{background:var(--medium);} .stat.s-medium b{color:var(--medium);}
.stat.s-low::before{background:var(--low);} .stat.s-low b{color:var(--low);}
.stat.s-info::before{background:var(--info);} .stat.s-info b{color:var(--info);}
.panel{margin-top:24px;border:1px solid var(--border);border-radius:18px;background:var(--panel);
  padding:24px 26px;box-shadow:0 10px 30px rgba(0,0,0,.28);}
.panel > h2{margin:0 0 16px;font-size:17px;letter-spacing:.04em;display:flex;align-items:center;gap:10px;}
.panel > h2::before{content:"";width:4px;height:18px;border-radius:2px;background:linear-gradient(180deg,var(--accent),transparent);}
.highlights{margin:0;padding-left:20px;}
.highlights li{margin:7px 0;color:#cfdcf2;}
.highlights li::marker{color:var(--accent);}
table{width:100%;border-collapse:collapse;font-size:13.6px;}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid rgba(120,160,220,.12);vertical-align:top;}
th{color:var(--muted);font-weight:600;font-size:12px;letter-spacing:.08em;text-transform:uppercase;
  background:rgba(61,125,255,.05);}
tbody tr:last-child td{border-bottom:none;}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.04em;}
.pill.ok{color:var(--ok);background:rgba(46,204,143,.12);border:1px solid rgba(46,204,143,.3);}
.pill.fail{color:var(--high);background:rgba(255,77,94,.12);border:1px solid rgba(255,77,94,.32);}
.pill.skip{color:var(--muted);background:rgba(147,164,194,.1);border:1px solid rgba(147,164,194,.26);}
.badge{display:inline-block;padding:3px 11px;border-radius:6px;font-size:11.5px;font-weight:800;
  letter-spacing:.1em;white-space:nowrap;}
.sev-high .badge,.badge.high{color:#fff;background:linear-gradient(135deg,#ff5a68,#d92b3f);}
.sev-medium .badge,.badge.medium{color:#2a1600;background:linear-gradient(135deg,#ffb65c,#f28a24);}
.sev-low .badge,.badge.low{color:#2c2200;background:linear-gradient(135deg,#ffe089,#e9b81f);}
.sev-info .badge,.badge.info{color:#041a33;background:linear-gradient(135deg,#7fc0ff,#3d8bff);}
.finding{border:1px solid var(--border);border-left:4px solid var(--accent);border-radius:14px;
  padding:18px 20px;margin:14px 0;background:linear-gradient(180deg,var(--panel-2),rgba(9,16,30,.92));}
.finding.sev-high{border-left-color:var(--high);}
.finding.sev-medium{border-left-color:var(--medium);}
.finding.sev-low{border-left-color:var(--low);}
.finding.sev-info{border-left-color:var(--info);}
.finding-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px;}
.finding-head h3{margin:0;font-size:16px;font-weight:700;flex:1 1 240px;}
.finding-head .idx{color:#66799a;font-size:12px;font-family:Consolas,monospace;}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 10px;}
.chip{font-size:12px;color:#a9bdd9;background:rgba(61,125,255,.08);border:1px solid rgba(61,125,255,.2);
  border-radius:999px;padding:2px 10px;}
.finding p{margin:8px 0;color:#cfdcf2;}
pre{margin:10px 0;padding:14px 16px;border-radius:10px;background:#060d1b;border:1px solid rgba(120,160,220,.16);
  overflow-x:auto;font-size:12.6px;line-height:1.6;color:#9fe0c8;white-space:pre-wrap;word-break:break-word;}
code{background:rgba(120,160,220,.1);border-radius:4px;padding:1px 5px;font-size:12.6px;}
pre code{background:none;padding:0;font-size:inherit;}
.remedy{margin-top:12px;padding:12px 14px;border-radius:10px;background:rgba(46,204,143,.07);
  border:1px solid rgba(46,204,143,.2);}
.remedy .label{display:block;font-size:11px;letter-spacing:.14em;color:var(--ok);margin-bottom:4px;font-weight:700;}
.remedy p{margin:0;color:#c9e8da;}
.empty{color:var(--muted);text-align:center;padding:22px 0;}
details{margin-top:4px;}
details summary{cursor:pointer;color:#a9bdd9;font-size:13px;padding:6px 0;user-select:none;}
details[open] summary{color:var(--accent);}
footer{margin-top:30px;text-align:center;color:#5f7292;font-size:12px;letter-spacing:.06em;}
@media (max-width:820px){
  .stats{grid-template-columns:repeat(2,minmax(0,1fr));}
  .score{flex-basis:100%;flex-direction:row;gap:10px;padding:14px;}
  .score .num{font-size:36px;} .score .cap{writing-mode:horizontal-tb;}
  .page{padding:26px 14px 40px;}
  .panel{padding:18px 16px;}
}
@media print{
  body{background:#fff;color:#111;}
  .page{max-width:none;padding:10mm;}
  .hero,.panel,.finding,.stat{background:#fff;border-color:#d7dde7;box-shadow:none;}
  .hero::after{display:none;}
  .hero h1,.score .num,.score .lvl{color:#111;}
  .hero .target,.hero .meta,.kicker{color:#444;border-color:#ccc;}
  pre{background:#f6f8fa;border-color:#d7dde7;color:#1f2d3d;}
  th{background:#f3f5f9;color:#333;}
  td,th{border-color:#d7dde7;}
  .finding{break-inside:avoid;page-break-inside:avoid;}
  .remedy{background:#f2fbf6;border-color:#bfe6d3;color:#1f3d2f;}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact;}
}
"""

_LEVEL_CLASS = {"严重": "lv-critical", "高": "lv-high", "中": "lv-mid", "低": "lv-low", "信息": "lv-info"}


def _build_report_html(scan, analysis, title, now):
    scan = _as_dict(scan)
    analysis = _as_dict(analysis)
    counts = _as_dict(analysis.get("counts"))
    prioritized = _as_list(analysis.get("prioritized"))
    stats = _as_dict(analysis.get("stats"))
    target = _as_text(analysis.get("target")) or _as_text(scan.get("target")) or "未提供"
    score = _as_int(analysis.get("risk_score"))
    level = _as_text(analysis.get("risk_level")) or "信息"
    total = _as_int(analysis.get("total"))
    steps, steps_ok, steps_failed, steps_skipped = _normalize_steps(scan)
    category_stats = _as_dict(stats.get("by_category"))

    def esc(value):
        return html.escape(_as_text(value), quote=True)

    parts = []
    add = parts.append
    add('<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n')
    add('<meta name="viewport" content="width=device-width, initial-scale=1">\n')
    add('<title>%s</title>\n' % esc(_as_text(title) or "漏洞扫描报告"))
    add("<style>%s</style>\n</head>\n<body>\n<div class=\"page\">\n" % REPORT_CSS)

    # 顶部信息卡与风险评分
    add('<header class="hero">\n<div class="hero-main">\n')
    add('<span class="kicker">VULNERABILITY SCAN REPORT</span>\n')
    add("<h1>%s</h1>\n" % esc(_as_text(title) or "漏洞扫描报告"))
    add('<p class="target">扫描目标：<code>%s</code></p>\n' % esc(target))
    add('<p class="meta">生成时间：%s · 引擎：report-mcp v%s</p>\n' % (esc(_fmt_time(now)), VERSION))
    add("</div>\n")
    add('<div class="score %s">\n<div class="num">%d</div>\n<div class="lvl">%s</div>\n'
        '<div class="cap">RISK SCORE</div>\n</div>\n</header>\n'
        % (_LEVEL_CLASS.get(level, "lv-info"), score, esc(level)))

    # 严重度统计卡
    add('<section class="stats">\n')
    add('<div class="stat"><b>%d</b><span>发现总数</span></div>\n' % total)
    for severity in SEVERITY_ORDER:
        add('<div class="stat s-%s"><b>%d</b><span>%s</span></div>\n'
            % (severity, _as_int(counts.get(severity)), SEVERITY_LABEL[severity]))
    add("</section>\n")

    # 关键结论
    add('<section class="panel">\n<h2>关键结论</h2>\n')
    highlights = _as_list(analysis.get("highlights"))
    if highlights:
        add('<ul class="highlights">\n')
        for item in highlights:
            add("<li>%s</li>\n" % esc(item))
        add("</ul>\n")
    else:
        add('<p class="empty">暂无分析结论。</p>\n')
    add("</section>\n")

    # 步骤状态
    add('<section class="panel">\n<h2>扫描步骤状态</h2>\n')
    if steps:
        add("<table>\n<thead><tr><th>#</th><th>步骤</th><th>状态</th><th>备注</th></tr></thead>\n<tbody>\n")
        for pos, step in enumerate(steps, 1):
            status = _as_text(step["status"]).strip().lower().split(":", 1)[0].strip()
            if status in _OK_STATUS:
                pill = "ok"
            elif status in _FAIL_STATUS:
                pill = "fail"
            elif status in ("skipped", "skip", "跳过"):
                pill = "skip"
            else:
                pill = "skip"
            add("<tr><td>%d</td><td>%s</td><td><span class=\"pill %s\">%s</span></td><td>%s</td></tr>\n"
                % (pos, esc(step["step"]), pill, esc(_status_label(status)), esc(step["message"]) or "-"))
        add("</tbody>\n</table>\n")
        add('<p class="meta" style="margin-top:12px;color:#7d8eab;font-size:12.5px;">'
            '成功 %d 个 · 失败 %d 个 · 跳过 %d 个 · 共 %d 个</p>\n'
            % (steps_ok, steps_failed, steps_skipped, len(steps)))
    else:
        add('<p class="empty">本次结果未提供步骤信息。</p>\n')
    add("</section>\n")

    # 发现清单
    add('<section class="panel">\n<h2>发现清单（按严重度排序）</h2>\n')
    if prioritized:
        for finding in prioritized:
            severity = _as_text(finding.get("severity")) or "info"
            if severity not in SEVERITY_WEIGHT:
                severity = "info"
            add('<article class="finding %s">\n' % SEVERITY_CSS[severity])
            add('<div class="finding-head"><span class="badge %s">%s</span>'
                '<h3>%s</h3><span class="idx">#%d</span></div>\n'
                % (severity, SEVERITY_LABEL[severity], esc(finding.get("title")),
                   _as_int(finding.get("index"))))
            add('<div class="chips"><span class="chip">类别：%s</span>'
                '<span class="chip">严重度：%s</span></div>\n'
                % (esc(finding.get("category") or "未分类"), SEVERITY_LABEL[severity]))
            detail = _as_text(finding.get("detail")).strip()
            if detail:
                add("<p>%s</p>\n" % esc(detail))
            evidence = _as_text(finding.get("evidence")).strip()
            if evidence:
                add("<pre><code>%s</code></pre>\n" % esc(evidence))
            add('<div class="remedy"><span class="label">修复建议</span><p>%s</p></div>\n'
                % esc(finding.get("remediation") or _GENERIC_REMEDIATION))
            add("</article>\n")
    else:
        add('<p class="empty">本次扫描未发现安全问题。</p>\n')
    add("</section>\n")

    # PoC 证据
    add('<section class="panel">\n<h2>PoC 证据（XSS / SQLi）</h2>\n')
    poc_findings = [f for f in prioritized if _is_poc_finding(f)]
    if poc_findings:
        for finding in poc_findings:
            add('<div class="finding %s">\n<div class="finding-head"><span class="badge %s">%s</span>'
                "<h3>%s</h3></div>\n<pre><code>%s</code></pre>\n</div>\n"
                % (SEVERITY_CSS.get(_as_text(finding.get("severity")), "sev-info"),
                   _as_text(finding.get("severity")) if _as_text(finding.get("severity")) in SEVERITY_WEIGHT else "info",
                   SEVERITY_LABEL.get(_as_text(finding.get("severity")), "信息"),
                   esc(finding.get("title")),
                   esc(_as_text(finding.get("evidence")) or "（该发现未提供可复现证据）")))
    else:
        add('<p class="empty">本次结果中未包含 XSS / SQLi 类问题，暂无 PoC 证据。</p>\n')
    add("</section>\n")

    # 类别统计 + 附录
    add('<section class="panel">\n<h2>类别分布与原始数据</h2>\n')
    if category_stats:
        add("<table>\n<thead><tr><th>类别</th><th>发现数量</th></tr></thead>\n<tbody>\n")
        for category, number in sorted(category_stats.items(), key=lambda kv: (-_as_int(kv[1]), _as_text(kv[0]))):
            add("<tr><td>%s</td><td>%d</td></tr>\n" % (esc(category), _as_int(number)))
        add("</tbody>\n</table>\n")
    else:
        add('<p class="empty">暂无类别统计。</p>\n')
    add("<details><summary>附录：原始步骤状态（JSON）</summary>\n<pre><code>%s</code></pre>\n</details>\n"
        % esc(json.dumps(steps, ensure_ascii=False, indent=2)))
    add("</section>\n")

    add("<footer>report-mcp v%s · %s · 本报告由自动化工具生成，请结合人工复核结论使用</footer>\n"
        % (VERSION, esc(_fmt_time(now))))
    add("</div>\n</body>\n</html>\n")

    return "".join(parts)


# ---------------------------------------------------------------------------
# 工具 3：最小 Markdown 渲染器（无第三方依赖）
# ---------------------------------------------------------------------------

MD_CSS = """
:root{color-scheme:dark;}
*{box-sizing:border-box;}
html,body{margin:0;padding:0;}
body{
  min-height:100vh;line-height:1.7;font-size:15.5px;
  font-family:"Segoe UI","PingFang SC","Microsoft YaHei","Hiragino Sans GB",system-ui,-apple-system,sans-serif;
  -webkit-font-smoothing:antialiased;
}
body.theme-dark{color:#e6edf9;
  background:radial-gradient(900px 500px at 15% -10%,rgba(61,125,255,.16),transparent 62%),#070d18;}
body.theme-light{color:#1f2a37;
  background:radial-gradient(900px 500px at 15% -10%,rgba(61,125,255,.10),transparent 62%),#f7f9fc;}
.markdown-body{max-width:900px;margin:0 auto;padding:48px 28px 72px;}
.markdown-body h1,.markdown-body h2,.markdown-body h3,
.markdown-body h4,.markdown-body h5,.markdown-body h6{line-height:1.3;margin:1.6em 0 .6em;font-weight:750;}
.markdown-body h1{font-size:2rem;margin-top:0;padding-bottom:.4em;border-bottom:1px solid var(--line);}
.markdown-body h2{font-size:1.5rem;padding-bottom:.3em;border-bottom:1px solid var(--line);}
.markdown-body h3{font-size:1.22rem;}
.markdown-body h4{font-size:1.05rem;}
.markdown-body p{margin:.85em 0;}
.markdown-body a{color:var(--link);text-decoration:none;border-bottom:1px solid rgba(77,163,255,.4);}
.markdown-body a:hover{border-bottom-color:var(--link);}
.markdown-body ul,.markdown-body ol{margin:.8em 0;padding-left:1.6em;}
.markdown-body li{margin:.3em 0;}
.markdown-body li::marker{color:var(--accent);}
.markdown-body blockquote{margin:1em 0;padding:.7em 1.1em;color:var(--muted);
  border-left:3px solid var(--accent);background:var(--quote-bg);border-radius:0 10px 10px 0;}
.markdown-body blockquote p{margin:.2em 0;}
.markdown-body code{font-family:Consolas,"Cascadia Mono",Menlo,monospace;font-size:.9em;
  padding:.15em .42em;border-radius:5px;background:var(--code-bg);border:1px solid var(--line);}
.markdown-body pre{background:var(--pre-bg);border:1px solid var(--line);border-radius:12px;
  padding:16px 18px;overflow-x:auto;line-height:1.6;}
.markdown-body pre code{padding:0;border:none;background:none;font-size:.88em;color:var(--pre-text);}
.markdown-body table{width:100%;border-collapse:collapse;margin:1.1em 0;font-size:.94em;}
.markdown-body th,.markdown-body td{padding:10px 13px;border:1px solid var(--line);text-align:left;vertical-align:top;}
.markdown-body th{background:var(--th-bg);font-weight:650;color:var(--muted);font-size:.86em;letter-spacing:.05em;}
.markdown-body tr:nth-child(even) td{background:var(--zebra);}
.markdown-body hr{border:none;border-top:1px solid var(--line);margin:2em 0;}
.markdown-body strong{color:var(--strong);}
body.theme-dark{
  --accent:#4da3ff;--link:#7fbcff;--muted:#93a4c2;--strong:#ffffff;
  --line:rgba(120,160,220,.2);--quote-bg:rgba(61,125,255,.08);
  --code-bg:rgba(120,160,220,.12);--pre-bg:#060d1b;--pre-text:#9fe0c8;
  --th-bg:rgba(61,125,255,.08);--zebra:rgba(120,160,220,.04);
}
body.theme-light{
  color-scheme:light;
  --accent:#2563eb;--link:#1d4ed8;--muted:#5b6b82;--strong:#0f172a;
  --line:#dbe3ee;--quote-bg:rgba(37,99,235,.06);
  --code-bg:#eef2f8;--pre-bg:#f6f8fb;--pre-text:#1f3d2f;
  --th-bg:#f1f5fb;--zebra:#fafcff;
}
body.theme-light .markdown-body pre code{color:#243447;}
@media (max-width:720px){
  .markdown-body{padding:28px 16px 48px;font-size:15px;}
  .markdown-body table{display:block;overflow-x:auto;}
}
@media print{
  body{background:#fff !important;color:#111 !important;}
  .markdown-body{max-width:none;padding:10mm;}
  .markdown-body pre{background:#f6f8fa;color:#1f2d3d;}
  .markdown-body pre code{color:#1f2d3d;}
  .markdown-body h1,.markdown-body h2{color:#111;}
}
"""

_SAFE_URL = re.compile(r"^(?:https?://|mailto:|#|/|\.\.?/)", re.I)
_TABLE_SEP = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)*\|?\s*$")
_FENCE = re.compile(r"^\s*```+\s*([\w+-]*)\s*$")
_FENCE_END = re.compile(r"^\s*```+\s*$")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_UL_ITEM = re.compile(r"^\s*[-*+]\s+")
_OL_ITEM = re.compile(r"^\s*\d+[.)]\s+")
_HR = re.compile(r"^\s*([-*_])(?:\s*\1){2,}\s*$")


def _safe_url(url):
    """仅放行常见安全协议与相对路径，阻断 javascript: 等注入。"""
    raw = html.unescape(_as_text(url)).strip()
    if not raw or not _SAFE_URL.match(raw):
        return "#"
    return raw.replace('"', "%22").replace("'", "%27")


def _inline_md(text):
    """行内 Markdown：代码、粗体、斜体、删除线、链接；先转义再渲染。"""
    source = html.escape(_as_text(text), quote=False)
    codes = []

    def stash(match):
        codes.append(match.group(1))
        return "\x00%d\x00" % (len(codes) - 1)

    source = re.sub(r"`([^`\n]+)`", stash, source)
    source = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", source)
    source = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", source)
    source = re.sub(r"~~(.+?)~~", r"<del>\1</del>", source)

    def make_link(match):
        label = match.group(1)
        url = html.escape(_safe_url(match.group(2)), quote=True)
        return '<a href="%s" rel="noopener noreferrer" target="_blank">%s</a>' % (url, label)

    source = re.sub(r"\[([^\]\n]+)\]\(([^)\s]+)\)", make_link, source)

    def restore(match):
        return "<code>%s</code>" % codes[int(match.group(1))]

    return re.sub(r"\x00(\d+)\x00", restore, source)


def _split_table_row(line):
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    return [cell.strip().replace("\\|", "|") for cell in re.split(r"(?<!\\)\|", text)]


def _markdown_to_body(markdown):
    """按行解析最小 Markdown 子集，输出安全的 HTML 片段。"""
    lines = _as_text(markdown).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = []
    index = 0
    total = len(lines)

    while index < total:
        line = lines[index]
        stripped = line.strip()

        fence = _FENCE.match(line)
        if fence:
            language = fence.group(1)
            index += 1
            buffer = []
            while index < total and not _FENCE_END.match(lines[index]):
                buffer.append(lines[index])
                index += 1
            if index < total:
                index += 1
            css_class = ' class="language-%s"' % html.escape(language, quote=True) if language else ""
            out.append("<pre><code%s>%s</code></pre>"
                       % (css_class, html.escape("\n".join(buffer), quote=False)))
            continue

        if not stripped:
            index += 1
            continue

        heading = _HEADING.match(line)
        if heading:
            level = len(heading.group(1))
            out.append("<h%d>%s</h%d>" % (level, _inline_md(heading.group(2)), level))
            index += 1
            continue

        if _HR.match(stripped):
            out.append("<hr>")
            index += 1
            continue

        if stripped.startswith(">"):
            buffer = []
            while index < total and lines[index].strip().startswith(">"):
                content = lines[index].strip()[1:]
                if content.startswith(" "):
                    content = content[1:]
                buffer.append(content)
                index += 1
            out.append("<blockquote>%s</blockquote>" % _inline_md(" ".join(buffer)))
            continue

        if "|" in line and index + 1 < total and _TABLE_SEP.match(lines[index + 1]):
            headers = _split_table_row(line)
            index += 2
            rows = []
            while index < total and lines[index].strip() and "|" in lines[index]:
                rows.append(_split_table_row(lines[index]))
                index += 1
            pieces = ["<table><thead><tr>"]
            for cell in headers:
                pieces.append("<th>%s</th>" % _inline_md(cell))
            pieces.append("</tr></thead><tbody>")
            for row in rows:
                pieces.append("<tr>")
                for position in range(len(headers)):
                    cell = row[position] if position < len(row) else ""
                    pieces.append("<td>%s</td>" % _inline_md(cell))
                pieces.append("</tr>")
            pieces.append("</tbody></table>")
            out.append("".join(pieces))
            continue

        if _UL_ITEM.match(line):
            items = []
            while index < total and _UL_ITEM.match(lines[index]):
                items.append(_UL_ITEM.sub("", lines[index]))
                index += 1
            out.append("<ul>%s</ul>" % "".join("<li>%s</li>" % _inline_md(item) for item in items))
            continue

        if _OL_ITEM.match(line):
            items = []
            while index < total and _OL_ITEM.match(lines[index]):
                items.append(_OL_ITEM.sub("", lines[index]))
                index += 1
            out.append("<ol>%s</ol>" % "".join("<li>%s</li>" % _inline_md(item) for item in items))
            continue

        buffer = [stripped]
        index += 1
        while index < total:
            nxt = lines[index]
            next_stripped = nxt.strip()
            if not next_stripped:
                break
            if (_FENCE.match(nxt) or _HEADING.match(nxt) or next_stripped.startswith(">")
                    or _UL_ITEM.match(nxt) or _OL_ITEM.match(nxt) or _HR.match(next_stripped)):
                break
            if "|" in nxt and index + 1 < total and _TABLE_SEP.match(lines[index + 1]):
                break
            buffer.append(next_stripped)
            index += 1
        out.append("<p>%s</p>" % _inline_md(" ".join(buffer)))

    return "\n".join(out)


def render_html(markdown, title="漏洞扫描报告", theme="dark"):
    """将 Markdown 渲染为单文件 HTML（内联样式，全部内容已转义）。"""
    theme_key = _as_text(theme).strip().lower()
    if theme_key not in ("dark", "light"):
        theme_key = "dark"
    display_title = _as_text(title).strip() or "漏洞扫描报告"
    body = _markdown_to_body(markdown)
    page = ('<!DOCTYPE html>\n<html lang="zh-CN">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            "<title>%s</title>\n<style>%s</style>\n</head>\n"
            '<body class="theme-%s">\n<main class="markdown-body">\n%s\n</main>\n</body>\n</html>\n'
            % (html.escape(display_title, quote=True), MD_CSS, theme_key, body))
    return {
        "html": page,
        "title": display_title,
        "theme": theme_key,
        "bytes": len(page.encode("utf-8")),
    }


# ---------------------------------------------------------------------------
# 工具 2：generate_report
# ---------------------------------------------------------------------------

def _normalize_formats(value):
    if value is None:
        return ["md", "html"]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return ["md", "html"]
    formats = []
    for item in value:
        key = _as_text(item).strip().lower().lstrip(".")
        if key in ("md", "markdown") and "md" not in formats:
            formats.append("md")
        elif key in ("html", "htm") and "html" not in formats:
            formats.append("html")
    return formats or ["md"]


def generate_report(scan_result, output_dir="", title="", formats=None, analysis=None):
    """生成 Markdown / HTML 报告文件，返回文件路径与风险摘要。"""
    scan = _as_dict(scan_result)
    if not isinstance(analysis, dict) or not analysis:
        analysis = analyze_findings(scan)
    selected = _normalize_formats(formats)
    now = datetime.datetime.now()
    stamp = now.strftime("%Y%m%d_%H%M%S")
    report_title = _as_text(title).strip() or "漏洞扫描报告"
    target_dir = os.path.abspath(_as_text(output_dir).strip() or os.getcwd())
    os.makedirs(target_dir, exist_ok=True)

    files = []
    if "md" in selected:
        md_path = os.path.join(target_dir, "vulnscan_report_%s.md" % stamp)
        with open(md_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(_build_markdown(scan, analysis, report_title, now))
        files.append(md_path)
    if "html" in selected:
        html_path = os.path.join(target_dir, "vulnscan_report_%s.html" % stamp)
        with open(html_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(_build_report_html(scan, analysis, report_title, now))
        files.append(html_path)

    return {
        "files": files,
        "title": report_title,
        "target": _as_text(analysis.get("target")) or _as_text(scan.get("target")),
        "counts": _as_dict(analysis.get("counts")),
        "risk_level": _as_text(analysis.get("risk_level")),
        "risk_score": _as_int(analysis.get("risk_score")),
    }


# ---------------------------------------------------------------------------
# 工具注册与调用分发
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "analyze_findings",
        "description": "分析漏洞扫描结果（vulnscan full_scan 输出）：计算 0-100 风险评分与风险等级，"
                       "输出按严重度排序的发现清单、中文修复建议、关键结论与分类统计。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_result": {
                    "type": "object",
                    "description": "vulnscan full_scan 返回结构，含 target、steps、severity_counts、total_findings、findings[]",
                },
            },
            "required": ["scan_result"],
        },
    },
    {
        "name": "generate_report",
        "description": "基于扫描结果生成中文 Markdown 与单文件 HTML 报告，写入指定目录并返回文件绝对路径。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_result": {"type": "object", "description": "vulnscan full_scan 返回结构"},
                "output_dir": {"type": "string", "description": "报告输出目录，不存在时自动创建"},
                "title": {"type": "string", "description": "报告标题，默认「漏洞扫描报告」"},
                "formats": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["md", "html"]},
                    "description": "输出格式，默认同时生成 md 与 html",
                },
                "analysis": {
                    "type": "object",
                    "description": "可选，analyze_findings 的结果；不传则内部自动分析",
                },
            },
            "required": ["scan_result", "output_dir"],
        },
    },
    {
        "name": "render_html",
        "description": "将任意 Markdown 渲染为单文件 HTML（内联 CSS，支持标题、列表、表格、代码块、"
                       "引用、粗体、链接），theme 支持 dark / light。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "markdown": {"type": "string", "description": "Markdown 源文本"},
                "title": {"type": "string", "description": "HTML 标题，默认「漏洞扫描报告」"},
                "theme": {"type": "string", "enum": ["dark", "light"], "description": "主题，默认 dark"},
            },
            "required": ["markdown"],
        },
    },
]


def _call_tool(name, arguments):
    args = _as_dict(arguments)
    if name == "analyze_findings":
        return analyze_findings(args.get("scan_result"))
    if name == "generate_report":
        return generate_report(
            args.get("scan_result"),
            args.get("output_dir"),
            args.get("title") or "",
            args.get("formats"),
            args.get("analysis"),
        )
    if name == "render_html":
        markdown = args.get("markdown")
        if markdown is None:
            markdown = ""
        if not isinstance(markdown, str):
            raise ValueError("markdown 参数必须是字符串")
        return render_html(markdown, args.get("title") or "漏洞扫描报告", args.get("theme") or "dark")
    raise KeyError("未知工具：%s" % name)


# ---------------------------------------------------------------------------
# JSON-RPC 处理与主循环
# ---------------------------------------------------------------------------

def _result(message_id, result):
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _error(message_id, code, message):
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def _handle_request(message):
    """处理单条消息：返回响应字典，通知或客户端响应返回 None。"""
    msg = _as_dict(message)
    method = msg.get("method")
    params = _as_dict(msg.get("params"))

    if not isinstance(method, str):
        return None

    if "id" not in msg:
        # 通知一律不回复；initialized 属于正常握手，不打日志
        if method != "notifications/initialized":
            log("忽略未知通知：%s" % method)
        return None

    message_id = msg.get("id")

    if method == "initialize":
        version = params.get("protocolVersion")
        if not isinstance(version, str) or not version:
            version = DEFAULT_PROTOCOL
        return _result(message_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": VERSION},
        })

    if method == "ping":
        return _result(message_id, {})

    if method == "tools/list":
        return _result(message_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = _as_text(params.get("name"))
        try:
            data = _call_tool(tool_name, params.get("arguments"))
            text = json.dumps(data, ensure_ascii=False)
            return _result(message_id, {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            })
        except Exception as exc:
            log("工具调用失败 %s：%s" % (tool_name, exc))
            return _result(message_id, {
                "content": [{"type": "text", "text": "工具执行失败：%s" % exc}],
                "isError": True,
            })

    return _error(message_id, -32601, "Method not found: %s" % method)


def main():
    log("report-mcp v%s 启动，等待 stdio 请求" % VERSION)
    stream = sys.stdin.buffer
    while True:
        try:
            incoming = _read_message(stream)
        except Exception as exc:
            log("读取消息失败：%s" % exc)
            break
        if incoming is None:
            break
        raw, framed = incoming
        try:
            message = json.loads(raw)
        except Exception as exc:
            log("JSON 解析失败：%s" % exc)
            _write_message(_error(None, -32700, "Parse error"), framed)
            continue
        response = _handle_request(message)
        if response is None:
            continue
        try:
            _write_message(response, framed)
        except Exception as exc:
            log("写出响应失败：%s" % exc)
            break
    log("输入结束，正常退出")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(0)
