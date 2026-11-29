# VulnScan Agent

面向 AI 编码助手 **pi** 的漏洞扫描与报告生成工具集：两个零依赖 MCP 服务器、一个可直接对话调用的 `vuln-report` Skill，以及一个深色风格的图形化控制台。

只需 Python，不需要 Docker、nmap、nuclei 等外部二进制。

![控制台截图](docs/screenshot.png)

## 功能特性

- **零依赖漏洞扫描 MCP**：端口扫描、HTTP 指纹与安全响应头审计、敏感目录探测、反射型 XSS 检测、报错型 SQLi 检测、一键综合扫描。
- **零依赖报告 MCP**：自动分析扫描结果、计算风险评分、按严重度排序、映射中文修复建议，输出 Markdown 与单文件 HTML 报告。
- **`vuln-report` Skill**：把「扫描 → 分析 → 报告」固化为 pi 可复用流程，一句话即可产出完整漏扫报告。
- **图形化控制台**：实时进度、环形风险评分、四色统计、可展开发现清单、PoC 复制、报告导出与本地历史记录。
- **纯标准库**：仅使用 Python 标准库与原生 HTML/CSS/JS，无第三方依赖、无外部 CDN。

## 架构

```mermaid
flowchart LR
    U[用户] -->|对话 / 指令| P[pi 编码助手]
    P -->|mcp__vulnscan| V[vulnscan MCP]
    P -->|mcp__report| R[report MCP]
    P -->|/skill:vuln-report| S[漏扫报告 Skill]
    S --> V
    S --> R
    G[Web 控制台] -->|stdio JSON-RPC| V
    G -->|stdio JSON-RPC| R
    V --> T[授权目标 / 靶场]
    R --> F[Markdown / HTML 报告]
```

## 目录结构

```text
vulnscan-agent/
├── mcp/
│   ├── vulnscan/server.py      # 漏洞扫描 MCP（6 个工具）
│   └── report/server.py        # 报告编写 MCP（3 个工具）
├── skills/
│   └── vuln-report/SKILL.md    # 漏扫报告制作 Skill
├── web/
│   ├── server.py               # 控制台后端（HTTP + MCP 客户端 + 任务队列）
│   └── static/                 # index.html / style.css / app.js
├── reports/                    # 报告输出目录（运行时生成，已忽略）
├── docs/screenshot.png
├── mcp.json.example            # pi MCP 配置示例
├── README.md
└── LICENSE
```

## 环境要求

- Python 3.10 及以上（开发与验证使用 3.15.1）
- 无第三方 Python 包
- 可选：[pi 编码助手](https://github.com/badlogic/pi-mono)，用于对话式调用

## 快速开始：图形化控制台

```bash
git clone https://github.com/hellow-hhh/vulnscan-agent.git
cd vulnscan-agent
python web/server.py --port 8848
```

打开 <http://127.0.0.1:8848>，输入已授权的目标地址即可扫描：

- 目标地址支持不带协议，例如 `127.0.0.1:8080`，会自动补全 `http://`。
- 端口默认 `80,443,8080,8443`，也可只填被测服务端口以加快速度。
- 扫描完成后可在线查看风险评分与发现清单，并导出 HTML / Markdown 报告。

可选环境变量：

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `VULNSCAN_REPORTS_DIR` | 报告输出目录 | `<repo>/reports` |
| `VULNSCAN_MCP` | 扫描 MCP 脚本路径 | `<repo>/mcp/vulnscan/server.py` |
| `REPORT_MCP` | 报告 MCP 脚本路径 | `<repo>/mcp/report/server.py` |

> 如果报告目录因权限限制不可写，可将其指向其他可写目录后重启服务。

## 接入 pi

### 1. 注册 MCP 服务器

编辑 pi 的 `mcp.json`（`pi mcp list` 会显示实际路径），参考 [mcp.json.example](mcp.json.example)：

```json
{
  "mcpServers": {
    "vulnscan": {
      "command": "python",
      "args": ["/ABSOLUTE/PATH/TO/vulnscan-agent/mcp/vulnscan/server.py"]
    },
    "report": {
      "command": "python",
      "args": ["/ABSOLUTE/PATH/TO/vulnscan-agent/mcp/report/server.py"]
    }
  }
}
```

或使用命令行注册：

```bash
pi mcp add vulnscan -- python /ABSOLUTE/PATH/TO/vulnscan-agent/mcp/vulnscan/server.py
pi mcp add report   -- python /ABSOLUTE/PATH/TO/vulnscan-agent/mcp/report/server.py
pi mcp list
```

### 2. 安装 Skill

把 `skills/vuln-report` 整个目录复制到 pi 的用户级技能目录：

- Linux / macOS：`~/.pi/agent/skills/vuln-report/`
- Windows：`%USERPROFILE%\.pi\agent\skills\vuln-report\`（若设置了 `PI_CODING_AGENT_DIR`，则放到该目录下的 `skills/`）

也可以放到项目的 `.pi/skills/vuln-report/`。重新启动 pi 后，技能列表中出现 `vuln-report` 即安装成功。

### 3. 使用

```bash
pi
```

```text
/skill:vuln-report 对 http://127.0.0.1:8080/search?q=test 做一次漏洞扫描并生成中文报告
```

Skill 会依次调用 `full_scan`、`analyze_findings`、`generate_report`，最后返回风险等级、Top 风险、PoC 与报告路径。

## MCP 工具参考

### vulnscan MCP

| 工具 | 参数 | 说明 |
| --- | --- | --- |
| `full_scan` | `url`, `ports` | 综合扫描：HTTP 探测 + 目录 + XSS + SQLi + 端口，并汇总发现 |
| `port_scan` | `host`, `ports`, `timeout_ms` | TCP connect 端口扫描，支持 `1-1024` 与逗号列表 |
| `http_probe` | `url`, `timeout_s` | 状态码、标题、响应头、安全头审计、Cookie 属性检查 |
| `dir_scan` | `base_url`, `timeout_s`, `threads` | 内置 60+ 条敏感路径字典的目录探测 |
| `xss_scan` | `url`, `params` | 对查询参数注入标记与 payload，检测未编码回显并生成 PoC |
| `sqli_scan` | `url`, `params` | 注入引号等字符，匹配数据库报错特征并给出可疑参数 |

### report MCP

| 工具 | 参数 | 说明 |
| --- | --- | --- |
| `analyze_findings` | `scan_result` | 计算 0-100 风险评分与等级，按严重度排序并映射中文修复建议 |
| `generate_report` | `scan_result`, `output_dir`, `title`, `formats`, `analysis` | 生成 Markdown 与单文件 HTML 报告 |
| `render_html` | `markdown`, `title`, `theme` | 将任意 Markdown 渲染为深色/浅色单文件 HTML |

风险评分权重：`high=40`、`medium=15`、`low=5`、`info=1`，累加后封顶 100。

## Web API

| 方法与路径 | 说明 |
| --- | --- |
| `POST /api/scan` | 提交扫描任务，body 为 `{"url": "...", "ports": "80,443"}`，返回 `job_id` |
| `GET /api/jobs/<job_id>` | 查询任务状态、进度、扫描结果、分析与报告链接 |
| `GET /api/jobs` | 最近 20 条任务摘要（内存） |
| `GET /api/report/<job_id>/html` | 在线查看 HTML 报告 |
| `GET /api/report/<job_id>/md` | 下载 Markdown 报告 |

任务状态：`queued → scanning → analyzing → reporting → done`，失败为 `error`。

## 扫描能力与限制

- 目录字典为内置常见路径，未做递归爬虫与全量字典爆破。
- XSS / SQLi 为轻量检测：只在 URL 现有查询参数上测试，**目标地址不带参数时 0 命中属正常现象**。
- 不做破坏性操作，不使用盲注 sleep 探测；适合快速自查与 CTF 靶场验证，不等同于专业漏扫器。
- 对公网站点连续扫描可能触发限流，建议降低频率或只跑单项工具。
- 不支持 Brotli 解压；端口 banner 依赖目标主动返回。

## 安全与合规

本项目仅用于**已获得明确授权的**资产、CTF 靶场与公开演示站点。请勿对未授权目标发起扫描。使用者需自行承担因不当使用产生的一切责任。

## 技术栈

- Python 标准库：`http.server`、`socket`、`urllib`、`threading`、`json`
- MCP over stdio（JSON-RPC 2.0，兼容换行帧与 `Content-Length` 帧）
- 原生 HTML / CSS / JavaScript，无框架、无构建步骤

## License

[MIT](LICENSE)
