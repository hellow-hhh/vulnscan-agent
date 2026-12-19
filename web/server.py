#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""VulnScan Agent Web 服务（纯 Python 标准库实现）。

职责：
  - 提供静态前端页面与 JSON API
  - 以子进程 stdio 方式调用 vulnscan / report 两个 MCP 服务器
  - 在后台线程中执行「扫描 → 分析 → 报告」流水线，HTTP 请求不阻塞

用法：python web/server.py --port 8848
日志统一写 stderr；stdout 仅用于 HTTP 响应（由 http.server 负责）。
"""

import argparse
import datetime
import ipaddress
import json
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

WEB_DIR = Path(__file__).resolve().parent
ROOT_DIR = WEB_DIR.parent
STATIC_DIR = WEB_DIR / "static"
REPORTS_DIR = Path(os.environ.get("VULNSCAN_REPORTS_DIR") or (ROOT_DIR / "reports"))

SCAN_MCP = Path(os.environ.get("VULNSCAN_MCP") or (ROOT_DIR / "mcp" / "vulnscan" / "server.py"))
REPORT_MCP = Path(os.environ.get("REPORT_MCP") or (ROOT_DIR / "mcp" / "report" / "server.py"))

SCAN_TIMEOUT = 300          # 扫描阶段超时（秒）
REPORT_TIMEOUT = 60         # 分析 / 报告阶段超时（秒）
DEFAULT_PORTS = "80,443,8080,8443"
MAX_BODY = 1024 * 1024      # 请求体上限
MAX_JOBS = 60               # 内存中最多保留的任务数
RECENT_JOBS = 20            # /api/jobs 返回条数

PROGRESS_STEPS = [
    ("http_probe", "HTTP 探测与响应头审计", 0.0),
    ("port_scan", "TCP 端口扫描", 2.0),
    ("dir_scan", "敏感目录与文件探测", 10.0),
    ("xss_scan", "反射型 XSS 检测", 26.0),
    ("sqli_scan", "SQL 注入检测", 33.0),
]
STEP_LABELS = {key: label for key, label, _ in PROGRESS_STEPS}
CORE_STEPS = ("http_probe", "dir_scan")   # 全部失败即判定目标不可达

# 默认只允许回环 / 私网目标；公网目标需在请求中显式 allow_remote=true
ALLOW_REMOTE = os.environ.get("VULNSCAN_ALLOW_REMOTE", "").strip().lower() in (
    "1", "true", "yes", "on")

# 与 vulnscan MCP 保持一致的严重度判定（用于单项工具重试后合并结果）
RISKY_PORTS = {21, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900,
               6379, 7001, 9200, 11211, 27017}
HIGH_PATH_KW = (".git", ".env", "backup.zip", "backup.sql", "backup.tar.gz",
                "dump.sql", "db.sql", ".zip", ".rar", ".tar.gz", "phpinfo",
                "actuator/env", "actuator/heapdump", "config.php.bak",
                "config.php~", "wp-config", "server-status", "server-info",
                "web-inf", "jenkins/script", "console/login", "swagger.json",
                "v2/api-docs", "graphql")
LOW_PATH_KW = ("admin", "login", "manager", "console", "phpmyadmin", "pma",
               "swagger", "api-docs", "actuator", "uploads", "files", "logs",
               "debug", "test.php", "setup.php", "info.php")

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
SEVERITY_KEYS = ("high", "medium", "low", "info")

JOBS = {}
JOB_IDS = []
LOCK = threading.RLock()

MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
}


def log(message):
    """日志只写 stderr。"""
    try:
        sys.stderr.write("[web] %s\n" % message)
        sys.stderr.flush()
    except Exception:
        pass


def now_text():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------------------
# MCP stdio 客户端
# ---------------------------------------------------------------------------

class MCPError(Exception):
    """MCP 调用失败 / 超时。"""


class MCPClient:
    """一个 MCP 子进程会话：initialize → notifications/initialized → tools/call。"""

    def __init__(self, script, name, default_timeout):
        self.script = str(script)
        self.name = name
        self.default_timeout = default_timeout
        self.proc = None
        self.reader = None
        self.outbox = queue.Queue()
        self.msg_id = 0
        self.send_lock = threading.Lock()
        self.closed = False

    def start(self):
        if not os.path.isfile(self.script):
            raise MCPError("找不到 MCP 服务脚本：%s" % self.script)
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        try:
            self.proc = subprocess.Popen(
                [sys.executable, "-u", self.script],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,  # 子进程日志直接转发到当前 stderr
                cwd=str(ROOT_DIR),
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise MCPError("启动 MCP 失败（%s）：%s" % (self.name, exc))
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()
        self._request("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "vulnscan-web", "version": "1.0.0"},
        }, timeout=20)
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

    def _read_loop(self):
        stream = self.proc.stdout if self.proc else None
        if stream is None:
            self.outbox.put(None)
            return
        try:
            for line in stream:
                text = line.strip()
                if not text:
                    continue
                self.outbox.put(text)
        except Exception:
            pass
        finally:
            self.outbox.put(None)

    def _send(self, payload):
        with self.send_lock:
            if self.proc is None or self.proc.stdin is None or self.proc.poll() is not None:
                raise MCPError("%s 子进程不可用" % self.name)
            try:
                self.proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
                self.proc.stdin.flush()
            except (OSError, ValueError) as exc:
                raise MCPError("%s 写入失败：%s" % (self.name, exc))

    def _request(self, method, params, timeout=None):
        limit = timeout or self.default_timeout
        self.msg_id += 1
        request_id = self.msg_id
        self._send({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        deadline = time.time() + limit
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                self.close()
                raise MCPError("%s.%s 调用超时（%ds）" % (self.name, method, int(limit)))
            try:
                raw = self.outbox.get(timeout=remain)
            except queue.Empty:
                self.close()
                raise MCPError("%s.%s 调用超时（%ds）" % (self.name, method, int(limit)))
            if raw is None:
                raise MCPError("%s 子进程已退出" % self.name)
            try:
                message = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(message, dict) or message.get("id") != request_id:
                continue
            if "error" in message:
                err = message.get("error") or {}
                raise MCPError("%s 返回错误：%s" % (self.name, err.get("message") or err))
            return message.get("result") or {}

    def call_tool(self, name, arguments, timeout=None):
        result = self._request("tools/call", {"name": name, "arguments": arguments}, timeout=timeout)
        content = result.get("content") or []
        text = ""
        if content and isinstance(content[0], dict):
            text = content[0].get("text") or ""
        if result.get("isError"):
            raise MCPError("%s 执行失败：%s" % (name, text or "未知错误"))
        try:
            return json.loads(text)
        except ValueError as exc:
            raise MCPError("%s 返回内容无法解析：%s" % (name, exc))

    def close(self):
        if self.closed:
            return
        self.closed = True
        proc = self.proc
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 任务管理
# ---------------------------------------------------------------------------

class ForbiddenTarget(ValueError):
    """目标不在默认允许范围（回环 / 私网）内。"""


def normalize_url(raw):
    """校验并规范化目标 URL：拒绝空白、非法 scheme / 主机与越界端口。"""
    url = (raw or "").strip()
    if not url:
        raise ValueError("请填写目标地址")
    if re.search(r"\s", url):
        raise ValueError("目标地址不能包含空白字符，示例：http://127.0.0.1:8080")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("仅支持 http / https 目标")
    host = parts.hostname or ""
    if not host:
        raise ValueError("无法解析目标主机，示例：http://127.0.0.1:8080")
    if not (re.match(r"^[A-Za-z0-9._-]+$", host) or re.match(r"^[0-9A-Fa-f:.]+$", host)):
        raise ValueError("目标主机包含非法字符：%s" % host)
    try:
        port = parts.port
    except ValueError:
        raise ValueError("目标端口非法或超出范围（1-65535）")
    if port is not None and not 0 < port < 65536:
        raise ValueError("目标端口超出范围（1-65535）")
    return url


def normalize_ports(raw):
    text = (raw or "").strip()
    if not text:
        return DEFAULT_PORTS
    if not re.fullmatch(r"[0-9,\-\s]{1,200}", text):
        raise ValueError("端口格式不合法，示例：80,443,8080 或 1-1024")
    if not re.search(r"\d", text):
        raise ValueError("端口格式不合法，示例：80,443,8080")
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                lo, hi = [int(item) for item in part.split("-", 1)]
            else:
                lo = hi = int(part)
        except ValueError:
            raise ValueError("端口格式不合法：%s" % part)
        if not (0 < lo < 65536 and 0 < hi < 65536):
            raise ValueError("端口超出范围（1-65535）：%s" % part)
    return text


def check_target_allowed(url, allow_remote):
    """目标白名单：默认只允许回环 / 私网，公网目标需 allow_remote=True。"""
    host = urlsplit(url).hostname
    try:
        ip_text = socket.gethostbyname(host)
    except Exception:
        try:
            infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
        except Exception as exc:
            raise ValueError("无法解析目标主机 %s：%s" % (host, exc))
        if not infos:
            raise ValueError("无法解析目标主机 %s" % host)
        ip_text = infos[0][4][0]
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        raise ValueError("目标 IP 非法：%s" % ip_text)
    if allow_remote or ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
        return ip_text
    raise ForbiddenTarget(
        "目标 %s（%s）不是回环 / 私网地址；默认仅允许扫描本机与内网目标，"
        "如已获得明确授权请勾选「允许公网目标」后重试" % (host, ip_text))


def _progress_snapshot():
    return [{"step": key, "label": label, "status": "pending"}
            for key, label, _ in PROGRESS_STEPS]


def _prune_jobs():
    while len(JOB_IDS) > MAX_JOBS:
        old = JOB_IDS.pop(0)
        JOBS.pop(old, None)


def create_job(url, ports, allow_remote=False):
    job_id = uuid.uuid4().hex[:12]
    job = {
        "job_id": job_id,
        "url": url,
        "ports": ports,
        "allow_remote": bool(allow_remote),
        "status": "queued",
        "progress": _progress_snapshot(),
        "scan": None,
        "analysis": None,
        "error": None,
        "report": None,
        "created_at": now_text(),
        "finished_at": None,
        "_files": {},
        "_scan_started": None,
    }
    with LOCK:
        JOBS[job_id] = job
        JOB_IDS.append(job_id)
        _prune_jobs()
    thread = threading.Thread(target=run_job, args=(job_id,), daemon=True)
    thread.start()
    return job_id


def job_view(job):
    with LOCK:
        return {
            "job_id": job["job_id"],
            "url": job["url"],
            "status": job["status"],
            "progress": [dict(item) for item in job["progress"]],
            "scan": job["scan"],
            "analysis": job["analysis"],
            "error": job["error"],
            "report": job["report"],
            "created_at": job["created_at"],
            "finished_at": job["finished_at"],
        }


def job_summary(job):
    analysis = job.get("analysis") or {}
    scan = job.get("scan") or {}
    return {
        "job_id": job["job_id"],
        "url": job["url"],
        "status": job["status"],
        "total": analysis.get("total") if analysis else scan.get("total_findings", 0),
        "counts": analysis.get("counts") if analysis else scan.get("severity_counts", {}),
        "risk_score": analysis.get("risk_score") if analysis else None,
        "risk_level": analysis.get("risk_level") if analysis else None,
        "created_at": job["created_at"],
        "finished_at": job["finished_at"],
    }


def list_recent_jobs():
    with LOCK:
        items = []
        for job_id in reversed(JOB_IDS[-RECENT_JOBS:]):
            job = JOBS.get(job_id)
            if job:
                items.append(job_summary(job))
        return items


def _set_progress_status(job_id, step, status):
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        for item in job["progress"]:
            if item["step"] == step:
                item["status"] = status
                break


def _estimate_progress(job_id, stop_event, started_at):
    """扫描期间按经验耗时推进时间轴（结果返回后以真实状态覆盖）。"""
    last_index = -1
    while not stop_event.wait(0.35):
        elapsed = time.time() - started_at
        index = 0
        for position, (_, _, offset) in enumerate(PROGRESS_STEPS):
            if elapsed >= offset:
                index = position
        if index == last_index:
            continue
        last_index = index
        with LOCK:
            job = JOBS.get(job_id)
            if not job or job["status"] != "scanning":
                return
            for position, item in enumerate(job["progress"]):
                if position < index:
                    item["status"] = "ok"
                elif position == index:
                    item["status"] = "running"
                else:
                    item["status"] = "pending"


def _apply_real_steps(job_id, steps):
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        for item in job["progress"]:
            value = (steps or {}).get(item["step"])
            if value is None:
                item["status"] = "pending"
            elif str(value).lower().startswith("failed"):
                item["status"] = "failed"
            elif str(value).lower().startswith("skipped"):
                item["status"] = "skipped"
            elif str(value).lower().startswith("ok"):
                item["status"] = "ok"
            else:
                item["status"] = "pending"


def _host_of(url):
    return urlsplit(url).hostname or url


def _findings_from_retry(step, data):
    """把单项工具重试结果转换成 full_scan 同构的 findings。"""
    data = data if isinstance(data, dict) else {}
    findings = []
    if step == "http_probe":
        missing = [a.get("header") for a in data.get("security_headers_audit") or []
                   if not a.get("present")]
        if missing:
            findings.append({"severity": "low", "category": "http_probe",
                             "title": "缺少安全响应头", "detail": "、".join(missing),
                             "evidence": ""})
        if data.get("server") or data.get("x_powered_by"):
            findings.append({"severity": "low", "category": "http_probe",
                             "title": "版本/中间件信息泄露",
                             "detail": "Server=%s; X-Powered-By=%s" % (
                                 data.get("server") or "", data.get("x_powered_by") or ""),
                             "evidence": ""})
        issues = data.get("cookie_issues") or []
        if issues:
            # 与 full_scan 保持一致：所有 Cookie 的属性缺失合并为一条发现
            findings.append({"severity": "medium", "category": "http_probe",
                             "title": "Cookie 安全属性缺失", "detail": "；".join(issues),
                             "evidence": ""})
    elif step == "port_scan":
        for item in data.get("open_ports") or []:
            severity = "medium" if item.get("port") in RISKY_PORTS else "info"
            findings.append({"severity": severity, "category": "port_scan",
                             "title": "开放端口 %s (%s)" % (item.get("port"),
                                                         item.get("service_guess")),
                             "detail": item.get("banner") or "无 banner", "evidence": ""})
    elif step == "dir_scan":
        for hit in (data.get("hits") or [])[:40]:
            path_low = str(hit.get("path") or "").lower()
            if any(k in path_low for k in HIGH_PATH_KW):
                severity = "high"
            elif any(k in path_low for k in LOW_PATH_KW):
                severity = "low"
            else:
                severity = "info"
            findings.append({"severity": severity, "category": "dir_scan",
                             "title": "可访问敏感路径 %s" % hit.get("path"),
                             "detail": "状态码 %s，长度 %s" % (hit.get("status"),
                                                          hit.get("length")),
                             "evidence": hit.get("title") or ""})
    elif step == "xss_scan":
        for item in data.get("findings") or []:
            findings.append({"severity": item.get("risk") or "info", "category": "xss_scan",
                             "title": "参数 %s 存在反射型 XSS 风险" % item.get("param"),
                             "detail": item.get("reason") or "", "evidence": item.get("poc_url") or ""})
    elif step == "sqli_scan":
        for item in data.get("findings") or []:
            findings.append({"severity": item.get("risk") or "info", "category": "sqli_scan",
                             "title": "参数 %s 疑似 SQL 注入" % item.get("param"),
                             "detail": item.get("reason") or "", "evidence": item.get("poc_url") or ""})
    return findings


def _resort_scan(scan):
    findings = scan.get("findings") or []
    findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9))
    counts = {key: 0 for key in SEVERITY_KEYS}
    for item in findings:
        severity = item.get("severity")
        if severity in counts:
            counts[severity] += 1
        else:
            counts["info"] += 1
    scan["findings"] = findings
    scan["severity_counts"] = counts
    scan["total_findings"] = len(findings)
    return scan


def _retry_failed_steps(client, job_id, url, ports, allow_remote, scan):
    """对 failed 的步骤各重试一次单项工具，并合并结果。"""
    steps = scan.get("steps") or {}
    failed = [name for name, value in steps.items()
              if name in STEP_LABELS and str(value).lower().startswith("failed")]
    if not failed:
        return scan
    host = _host_of(url)
    for name in failed:
        if name == "http_probe":
            args = {"url": url}
        elif name == "port_scan":
            args = {"host": host, "ports": ports}
        elif name == "dir_scan":
            args = {"base_url": url}
        else:
            args = {"url": url}
        args["allow_remote"] = bool(allow_remote)
        log("步骤 %s 失败，重试一次" % name)
        _set_progress_status(job_id, name, "running")
        try:
            data = client.call_tool(name, args, timeout=SCAN_TIMEOUT)
        except Exception as exc:
            log("步骤 %s 重试仍失败：%s" % (name, exc))
            continue
        found = _findings_from_retry(name, data)
        if found:
            scan.setdefault("findings", []).extend(found)
        if name in ("xss_scan", "sqli_scan") and not (data.get("tested_params") or []):
            steps[name] = "skipped: URL 无查询参数，无可测试注入点"
        else:
            steps[name] = "ok"
        _set_progress_status(job_id, name, steps[name].split(":", 1)[0])
    scan["steps"] = steps
    return _resort_scan(scan)


def _core_failure(scan):
    """核心步骤（HTTP 探测 / 目录探测）全部失败时返回错误说明，否则返回 None。"""
    steps = scan.get("steps") or {}
    for name in CORE_STEPS:
        if not str(steps.get(name) or "").lower().startswith("failed"):
            return None
    return "目标不可达或核心步骤全部失败（%s）" % "；".join(
        "%s: %s" % (name, steps.get(name)) for name in CORE_STEPS)


def _report_links(job_id):
    return {"md": "/api/report/%s/md" % job_id, "html": "/api/report/%s/html" % job_id}


def run_job(job_id):
    with LOCK:
        job = JOBS.get(job_id)
    if not job:
        return
    scan_client = None
    report_client = None
    stop_event = threading.Event()
    try:
        with LOCK:
            job["status"] = "scanning"
            job["_scan_started"] = time.time()
        estimator = threading.Thread(target=_estimate_progress,
                                     args=(job_id, stop_event, job["_scan_started"]),
                                     daemon=True)
        estimator.start()

        scan_client = MCPClient(SCAN_MCP, "vulnscan", SCAN_TIMEOUT)
        scan_client.start()
        allow_remote = bool(job.get("allow_remote"))
        scan = scan_client.call_tool("full_scan",
                                     {"url": job["url"], "ports": job["ports"],
                                      "allow_remote": allow_remote},
                                     timeout=SCAN_TIMEOUT)
        stop_event.set()
        scan = _retry_failed_steps(scan_client, job_id, job["url"], job["ports"],
                                   allow_remote, scan)
        _apply_real_steps(job_id, scan.get("steps") or {})
        with LOCK:
            job["scan"] = scan
        # 目标不可达 / 核心步骤全部失败时整体判定为 error，不再输出「成功但 0 结果」的报告
        failure = _core_failure(scan)
        if failure:
            raise RuntimeError(failure)

        with LOCK:
            job["status"] = "analyzing"
        report_client = MCPClient(REPORT_MCP, "report", REPORT_TIMEOUT)
        report_client.start()
        analysis = report_client.call_tool("analyze_findings", {"scan_result": scan},
                                           timeout=REPORT_TIMEOUT)
        with LOCK:
            job["analysis"] = analysis
            job["status"] = "reporting"

        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        title = "漏洞扫描报告 · %s" % _host_of(job["url"])
        generated = report_client.call_tool("generate_report", {
            "scan_result": scan,
            "output_dir": str(REPORTS_DIR),
            "title": title,
            "formats": ["md", "html"],
            "analysis": analysis,
        }, timeout=REPORT_TIMEOUT)

        files = {}
        for path in generated.get("files") or []:
            suffix = Path(path).suffix.lower().lstrip(".")
            if suffix in ("md", "html"):
                files[suffix] = path
        with LOCK:
            job["_files"] = files
            job["report"] = dict(_report_links(job_id), files=generated.get("files") or [],
                                 title=generated.get("title") or title)
            job["status"] = "done"
            job["finished_at"] = now_text()
        log("任务 %s 完成：%d 个发现，报告 %d 个文件" % (
            job_id, (job.get("analysis") or {}).get("total", 0), len(files)))
    except Exception as exc:
        stop_event.set()
        message = str(exc) or exc.__class__.__name__
        log("任务 %s 失败：%s" % (job_id, message))
        with LOCK:
            job["error"] = message
            job["status"] = "error"
            job["finished_at"] = now_text()
            for item in job["progress"]:
                if item["status"] == "running":
                    item["status"] = "failed"
    finally:
        stop_event.set()
        for client in (scan_client, report_client):
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# HTTP 服务
# ---------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "VulnScanWeb/1.0"
    timeout = 30  # 单连接读写超时，避免慢连接长期占用线程

    # -- 输出工具 --------------------------------------------------------
    def _send_bytes(self, code, data, content_type, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and data:
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _send_json(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(code, body, "application/json; charset=utf-8")

    def _error(self, code, message):
        self._send_json(code, {"error": message})

    def send_error(self, code, message=None, explain=None):
        """覆盖默认 HTML 错误页，统一返回 JSON。"""
        try:
            self._send_json(code, {"error": message or "请求无法处理"})
        except Exception:
            pass

    def log_message(self, fmt, *args):
        log("%s - %s" % (self.address_string(), fmt % args))

    # -- 路由 ------------------------------------------------------------
    def do_GET(self):
        try:
            path = unquote(urlsplit(self.path).path)
            if path in ("/", "/index.html"):
                self._serve_static("index.html")
            elif path.startswith("/api/"):
                self._handle_api_get(path)
            else:
                self._serve_static(path.lstrip("/"))
        except Exception as exc:
            log("GET %s 处理异常：%s" % (self.path, exc))
            self._error(500, "服务器内部错误")

    def do_POST(self):
        try:
            path = unquote(urlsplit(self.path).path)
            if path == "/api/scan":
                self._handle_scan()
            else:
                self._error(404, "接口不存在：%s" % path)
        except ForbiddenTarget as exc:
            self._error(403, str(exc))
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:
            log("POST %s 处理异常：%s" % (self.path, exc))
            self._error(500, "服务器内部错误")

    def do_HEAD(self):
        self.do_GET()

    # -- 静态资源 --------------------------------------------------------
    def _serve_static(self, name):
        if not name or ".." in name or name.startswith("/"):
            self._error(404, "资源不存在")
            return
        target = (STATIC_DIR / name).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except ValueError:
            self._error(404, "资源不存在")
            return
        if not target.is_file():
            self._error(404, "资源不存在")
            return
        content_type = MIME_TYPES.get(target.suffix.lower(), "application/octet-stream")
        try:
            data = target.read_bytes()
        except OSError as exc:
            log("读取静态资源失败 %s：%s" % (target, exc))
            self._error(500, "读取资源失败")
            return
        self._send_bytes(200, data, content_type)

    # -- API：GET --------------------------------------------------------
    def _handle_api_get(self, path):
        parts = [item for item in path.split("/") if item]
        # ["api", "..."]
        if parts == ["api", "jobs"]:
            self._send_json(200, {"jobs": list_recent_jobs()})
            return
        if len(parts) == 3 and parts[1] == "jobs":
            with LOCK:
                job = JOBS.get(parts[2])
                view = job_view(job) if job else None
            if view is None:
                self._error(404, "任务不存在：%s" % parts[2])
                return
            self._send_json(200, view)
            return
        if len(parts) == 4 and parts[1] == "report":
            self._serve_report(parts[2], parts[3])
            return
        self._error(404, "接口不存在：%s" % path)

    def _serve_report(self, job_id, kind):
        if kind not in ("md", "html"):
            self._error(404, "仅支持 md / html 报告")
            return
        with LOCK:
            job = JOBS.get(job_id)
            file_path = (job or {}).get("_files", {}).get(kind)
        if not job:
            self._error(404, "任务不存在：%s" % job_id)
            return
        if not file_path or not os.path.isfile(file_path):
            self._error(404, "报告文件不存在，可能尚未生成")
            return
        try:
            data = Path(file_path).read_bytes()
        except OSError as exc:
            log("读取报告失败 %s：%s" % (file_path, exc))
            self._error(500, "读取报告失败")
            return
        filename = os.path.basename(file_path)
        disposition = "inline" if kind == "html" else "attachment"
        content_type = "text/html; charset=utf-8" if kind == "html" else "text/markdown; charset=utf-8"
        self._send_bytes(200, data, content_type, {
            "Content-Disposition": '%s; filename="%s"' % (disposition, filename),
        })

    # -- API：POST /api/scan --------------------------------------------
    def _handle_scan(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ValueError("Content-Length 不合法")
        if length > MAX_BODY:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length) if length > 0 else b""
        if not raw:
            raise ValueError("请求体不能为空")
        try:
            payload = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            raise ValueError("请求体必须是合法 JSON")
        if not isinstance(payload, dict):
            raise ValueError("请求体必须是 JSON 对象")
        url = normalize_url(payload.get("url"))
        ports = normalize_ports(payload.get("ports"))
        allow_remote = bool(payload.get("allow_remote")) or ALLOW_REMOTE
        check_target_allowed(url, allow_remote)
        job_id = create_job(url, ports, allow_remote)
        log("创建任务 %s → %s（端口 %s，公网目标 %s）" % (
            job_id, url, ports, "允许" if allow_remote else "拒绝"))
        self._send_json(200, {"job_id": job_id, "url": url, "ports": ports,
                              "allow_remote": allow_remote})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="VulnScan Agent Web 服务")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址，默认 127.0.0.1")
    parser.add_argument("--port", type=int, default=8848, help="监听端口，默认 8848")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    httpd = Server((args.host, args.port), Handler)
    log("仓库根目录：%s" % ROOT_DIR)
    log("扫描 MCP：%s" % SCAN_MCP)
    log("报告 MCP：%s" % REPORT_MCP)
    log("报告目录：%s" % REPORTS_DIR)
    log("VulnScan Agent 已启动：http://%s:%d" % (args.host, args.port))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("收到中断，正在退出")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
