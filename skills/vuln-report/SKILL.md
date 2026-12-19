---
name: vuln-report
description: 对已授权目标执行漏洞扫描并生成中文 Markdown/HTML 报告。当用户要求扫描某个 URL、做漏洞扫描、出漏扫报告、复测漏洞，或提到 vulnscan、漏扫、渗透测试报告时使用。流程固定为：调用 vulnscan MCP 扫描 → 调用 report MCP 分析结果 → 调用 report MCP 生成报告。
---

# 漏扫报告制作

把「扫描 → 分析 → 报告」串成一条可复现的流水线，产出中文 Markdown 和单文件 HTML 报告。

## 前置条件

- 当前 pi 会话已连接两个 MCP 服务器：
  - `vulnscan`：`full_scan` / `port_scan` / `http_probe` / `dir_scan` / `xss_scan` / `sqli_scan`
  - `report`：`analyze_findings` / `generate_report` / `render_html`
- 如果系统提示里没有这两个服务器，先提示用户运行 `pi mcp list`，并按项目 README 的「接入 pi」一节补充 `mcp.json` 配置，不要伪造扫描结果。
- **只扫描用户明确授权的目标**（自有靶场、CTF 靶站、明确的演示站点）。用户未说明授权时，先询问再执行。

## 第 1 步：确认扫描范围

向用户确认或在已有信息中提取：

1. 目标 URL（必须是完整地址，缺 scheme 时补 `http://`）。
2. 端口范围，默认 `80,443,8080,8443`。
3. 如果目标页面存在查询参数，**直接把带参数的完整 URL 作为扫描目标**，例如：
   `http://demo.testfire.net/search.jsp?query=test`
   否则 `xss_scan` / `sqli_scan` 没有测试点，会得到 0 命中（这是正常现象，不代表没有漏洞）。
4. 目标地址默认只允许回环 / 私网（`127.0.0.1`、`192.168.x.x` 等）。若目标解析到公网 IP，
   需要用户明确确认已获授权后，在调用时追加 `"allow_remote": true`，否则工具会直接拒绝并返回错误。

## 第 2 步：调用 vulnscan 扫描

通过 `mcp__vulnscan` 命名空间代理（或 `mcp` 网关）调用：

```json
{"tool": "full_scan", "args": {"url": "http://目标地址", "ports": "80,443"}}
```

处理规则：

- 检查返回的 `status`：为 `error` 表示目标不可达或核心步骤（`http_probe` / `dir_scan`）全部失败，
  应直接告知用户「目标不可达」并停止后续分析与报告，不得输出「0 命中 = 安全」的结论。
- 检查返回的 `steps`：某一步骤为 `failed` 时，单独调用对应工具重试一次（`http_probe` / `dir_scan` / `xss_scan` / `sqli_scan`）。
- 步骤值为 `skipped: ...`（例如 URL 无查询参数）表示**未执行**，报告中要标注为「跳过」，不能写成「通过 / 未发现」。
- 仍失败的步骤要在报告中如实标注，不得编造该步骤的结论。
- `full_scan` 的 `xss_scan` 为 0 命中且 URL 带参数时，可单独调用一次 `xss_scan` 复核。
- 对同一目标避免反复全量扫描，防止触发限流。

## 第 3 步：调用 report 分析

把第 2 步的**原始扫描 JSON** 传给报告 MCP：

```json
{"tool": "analyze_findings", "args": {"scan_result": <第 2 步完整返回>}}
```

拿到 `risk_score`、`risk_level`、`prioritized`、`highlights`。若该工具不可用，按 `high=40 / medium=15 / low=5 / info=1` 加权（封顶 100）自行计算，并依据 `category` 给出修复建议，同时说明「报告 MCP 不可用，分析为手工完成」。

## 第 4 步：调用 report 生成报告

```json
{
  "tool": "generate_report",
  "args": {
    "scan_result": <第 2 步完整返回>,
    "output_dir": "reports",
    "title": "<站点标题或域名> 漏洞扫描报告",
    "formats": ["md", "html"],
    "analysis": <第 3 步分析结果>
  }
}
```

- 以工具返回的 `files` 绝对路径为准，不要自行猜测文件名。
- 需要单独渲染页面时用 `render_html`，支持 `theme: "dark"` / `"light"`。
- `output_dir` 只写相对路径（如 `reports`，相对 report MCP 的工作目录），或使用用户明确指定的可写绝对路径；
  不要在 Skill 或脚本里硬编码某台机器上的固定目录。
- 报告目录不存在时会自动创建；若仍失败，以工具返回的错误为准，请用户指定一个可写目录，不要猜测或伪造路径。

## 第 5 步：向用户汇总

回复必须包含：

1. 风险总览：风险等级 + high/medium/low/info 数量。
2. Top 3 风险，附可复现 PoC URL（XSS/SQLi 有证据时）。
3. 报告文件绝对路径（Markdown 与 HTML）。
4. 建议的修复优先级或复测计划。

事实与推断要分开标注；不得出现扫描结果中不存在的 IP、路径或证据。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| `xss_scan` / `sqli_scan` 0 命中 | 目标 URL 可能没有参数，改用带参数的完整 URL 复测；`steps` 为 `skipped` 时说明未测试 |
| 目录扫描很慢或超时 | 站点限流，减少重复扫描，只跑关键单项工具 |
| `steps` 中出现 failed | 单独重试对应工具，仍失败则在报告中注明 |
| `full_scan` 返回 `status: error` | 目标不可达或核心步骤全部失败，直接告知用户并停止出报告 |
| 返回「不是回环 / 私网地址」 | 默认白名单拦截；确认已获授权后加 `"allow_remote": true` 重试，并在回答中说明已开启 |
| 报告 MCP 未连接 | 提示用户检查 `mcp.json`，不要改用伪造报告 |

## 示例

用户：扫描 `http://127.0.0.1:8080/search?q=test` 并出报告。

执行：

1. `full_scan`（url 含 `q=test`）→ `status: ok`，5 个步骤均 ok，命中反射型 XSS。
2. `analyze_findings` → 得到 high 1 / medium 1 / low 4 / info 2 与修复建议。
3. `generate_report`（`formats: ["md","html"]`）→ 返回两个文件的绝对路径。
4. 回复风险总览、XSS PoC 与报告路径。

若目标解析到公网 IP（例如用户提供的演示站点），先确认授权，再在 `full_scan` 参数中加
`"allow_remote": true`；否则会收到「不是回环 / 私网地址」的拒绝信息。
