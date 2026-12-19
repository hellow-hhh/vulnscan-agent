#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vulnscan-mcp：零第三方依赖的漏洞扫描 MCP 服务器（stdio，换行分隔 JSON）。

仅用于扫描用户自己授权的 CTF 靶场 / 演示站点。stdout 只输出 MCP 协议消息，
所有日志输出到 stderr。
"""

import sys
import os
import json
import re
import ssl
import socket
import zlib
import time
import http.client
import ipaddress
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode, quote
from concurrent.futures import ThreadPoolExecutor, as_completed

SERVER_NAME = "vulnscan-mcp"
SERVER_VERSION = "1.1.0"
USER_AGENT = "vulnscan-mcp/1.1"
MAX_BODY = 512 * 1024          # 单次读取响应体上限（字节）
MAX_REDIRECTS = 5

# 默认只允许回环 / 私网目标；需要扫描公网目标时必须显式开启 allow_remote
ALLOW_REMOTE = os.environ.get("VULNSCAN_ALLOW_REMOTE", "").strip().lower() in (
    "1", "true", "yes", "on")


def log(msg):
    """日志只写 stderr，避免污染 MCP 协议通道。"""
    try:
        sys.stderr.write("[vulnscan] %s\n" % msg)
        sys.stderr.flush()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 基础 HTTP 客户端（基于 http.client，关闭证书校验、限制重定向次数）
# ---------------------------------------------------------------------------

def normalize_url(url):
    """校验并规范化 URL：自动补 http://，拒绝空白、非法 scheme / 主机与越界端口。"""
    url = (url or "").strip()
    if not url:
        raise ValueError("URL 不能为空")
    if re.search(r"\s", url):
        raise ValueError("URL 不能包含空白字符：%s" % url)
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    parts = urlsplit(url)
    if (parts.scheme or "").lower() not in ("http", "https"):
        raise ValueError("仅支持 http / https 目标：%s" % url)
    host = parts.hostname or ""
    if not host:
        raise ValueError("无法解析目标主机，示例：http://127.0.0.1:8080")
    # IPv6（已被 urlsplit 去掉方括号）与常规域名 / IPv4 分别校验字符集
    if not (re.match(r"^[A-Za-z0-9._-]+$", host) or re.match(r"^[0-9A-Fa-f:.]+$", host)):
        raise ValueError("目标主机包含非法字符：%s" % host)
    try:
        port = parts.port
    except ValueError:
        raise ValueError("目标端口非法或超出范围（1-65535）：%s" % url)
    if port is not None and not 0 < port < 65536:
        raise ValueError("目标端口超出范围（1-65535）：%s" % url)
    return url


def _extract_host(target):
    """从完整 URL 或 host:port 形式中提取主机名。"""
    text = (target or "").strip()
    if not text:
        raise ValueError("目标不能为空")
    if "://" in text:
        host = urlsplit(text).hostname
    else:
        host = urlsplit("//" + text.split("/", 1)[0]).hostname
    if not host:
        raise ValueError("无法解析目标主机：%s" % target)
    return host


def _resolve_ip(host):
    """解析主机到 IP：优先 IPv4，失败时回退 getaddrinfo（兼容 IPv6 字面量）。"""
    try:
        return socket.gethostbyname(host)
    except Exception:
        pass
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    except Exception as e:
        raise ValueError("无法解析主机 %s：%s" % (host, e))
    if not infos:
        raise ValueError("无法解析主机 %s" % host)
    return infos[0][4][0]


def assert_target_allowed(target, allow_remote=None):
    """目标白名单：默认只允许回环 / 私网地址，公网目标需显式开启 allow_remote。

    返回解析到的 IP 地址；主机无法解析时抛 ValueError。
    """
    remote = ALLOW_REMOTE if allow_remote is None else bool(allow_remote)
    host = _extract_host(target)
    ip_text = _resolve_ip(host)
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        raise ValueError("目标 IP 非法：%s" % ip_text)
    if remote:
        return ip_text
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
        return ip_text
    raise ValueError(
        "目标 %s（%s）不是回环 / 私网地址，默认拒绝扫描公网目标；"
        "如已获得明确授权，请显式开启 allow_remote（或设置环境变量 VULNSCAN_ALLOW_REMOTE=1）"
        % (host, ip_text))


def _decode_body(raw, headers):
    """根据 Content-Encoding / charset 解码响应体。"""
    enc = (headers.get("content-encoding") or "").lower()
    try:
        if "gzip" in enc:
            raw = zlib.decompress(raw, 16 + zlib.MAX_WBITS)
        elif "deflate" in enc:
            try:
                raw = zlib.decompress(raw)
            except zlib.error:
                raw = zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:
        pass
    charset = "utf-8"
    ctype = headers.get("content-type") or ""
    m = re.search(r"charset=([\w-]+)", ctype, re.I)
    if m:
        charset = m.group(1)
    else:
        head = raw[:2048].decode("ascii", "ignore")
        m = re.search(r'charset=["\']?([\w-]+)', head, re.I)
        if m:
            charset = m.group(1)
    try:
        return raw.decode(charset, "replace")
    except (LookupError, TypeError):
        return raw.decode("utf-8", "replace")


def _http_once(url, timeout, method="GET", body=None, extra_headers=None):
    """发送一次 HTTP 请求，返回 (status, headers_dict, text, raw_len)。不处理重定向。"""
    parts = urlsplit(url)
    scheme = (parts.scheme or "http").lower()
    host = parts.hostname
    if not host:
        raise ValueError("无法解析主机：%s" % url)
    port = parts.port
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*",
               "Accept-Encoding": "identity", "Connection": "close"}
    if extra_headers:
        headers.update(extra_headers)

    if scheme == "https":
        ctx = ssl._create_unverified_context()
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_BODY)
        status = resp.status
        hdrs = {}
        raw_headers = resp.getheaders()
        for k, v in raw_headers:
            lk = k.lower()
            if lk in hdrs:
                hdrs[lk] += ", " + v
            else:
                hdrs[lk] = v
        text = _decode_body(raw, hdrs)
        return status, hdrs, raw_headers, text, len(raw)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def http_fetch(url, timeout=8, method="GET", body=None, extra_headers=None):
    """带重定向跟随（最多 5 次）的请求，返回结构化结果。"""
    url = normalize_url(url)
    final_url = url
    status, headers, raw_headers, text, raw_len = 0, {}, [], "", 0
    for _ in range(MAX_REDIRECTS + 1):
        status, headers, raw_headers, text, raw_len = _http_once(
            final_url, timeout, method, body, extra_headers)
        loc = headers.get("location")
        if status in (301, 302, 303, 307, 308) and loc:
            final_url = _join_url(final_url, loc)
            if status == 303:
                method, body = "GET", None
            continue
        break
    return {
        "requested_url": url,
        "final_url": final_url,
        "status": status,
        "headers": headers,
        "raw_headers": raw_headers,
        "text": text,
        "body_length": raw_len,
    }


def _join_url(base, loc):
    """相对 Location 转绝对 URL。"""
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", loc):
        return loc
    p = urlsplit(base)
    if loc.startswith("/"):
        return urlunsplit((p.scheme, p.netloc, loc, "", ""))
    path = p.path.rsplit("/", 1)[0] + "/" + loc
    return urlunsplit((p.scheme, p.netloc, path, "", ""))


def set_query_param(url, name, value):
    """替换/新增 URL 查询参数，返回新 URL。"""
    parts = urlsplit(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    out, done = [], False
    for k, v in q:
        if k == name:
            out.append((k, value))
            done = True
        else:
            out.append((k, v))
    if not done:
        out.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(out, quote_via=quote), parts.fragment))


def extract_title(text):
    m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200]


def dir_url(base, path):
    """把 base_url 与字典相对路径拼接（保留 base 的目录部分）。"""
    p = urlsplit(normalize_url(base))
    base_path = p.path if p.path.endswith("/") else p.path.rsplit("/", 1)[0] + "/"
    if not base_path.startswith("/"):
        base_path = "/" + base_path
    return urlunsplit((p.scheme, p.netloc, base_path + path.lstrip("/"), "", ""))


# ---------------------------------------------------------------------------
# 工具 1：TCP 端口扫描
# ---------------------------------------------------------------------------

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2375: "docker", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 7001: "weblogic", 8000: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch",
    11211: "memcached", 27017: "mongodb", 5000: "http-alt", 5001: "https-alt",
}
HTTP_PORTS = {80, 8000, 8080, 8081, 8888, 9000, 9090, 5000, 7001}


def parse_ports(spec):
    """解析端口表达式："80,443" 或 "1-1024" 或混合。"""
    ports = set()
    for part in str(spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    return [p for p in sorted(ports) if 0 < p < 65536]


def _guess_service(port, banner):
    """按端口号猜测服务，再用 banner 关键字修正。"""
    b = (banner or "").lower()
    rules = [
        ("ssh-", "ssh"), ("ftp", "ftp"), ("smtp", "smtp"), ("pop3", "pop3"),
        ("imap", "imap"), ("mysql", "mysql"), ("redis", "redis"),
        ("mongodb", "mongodb"), ("postgres", "postgresql"), ("memcached", "memcached"),
        ("http/", "http"), ("nginx", "http"), ("apache", "http"),
    ]
    for kw, svc in rules:
        if kw in b:
            return svc
    return PORT_SERVICES.get(port, "unknown")


def _sanitize_banner(data):
    """把 banner 中的非可打印字节替换为空格，避免 TLS 等二进制噪声。"""
    txt = data.decode("latin-1", "replace")
    if not txt:
        return ""
    printable = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in txt)
    printable = re.sub(r"\s+", " ", printable).strip()
    # 可打印字符占比过低视为二进制响应，直接丢弃
    if len(printable) < 4 or len(printable) < len(txt) * 0.6:
        return ""
    return printable[:120]


def _grab_banner(host, port, timeout):
    """尝试读取服务 banner（HTTP 端口主动发 HEAD 请求）。"""
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(max(0.3, min(1.0, timeout)))
        try:
            if port in HTTP_PORTS:
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            data = s.recv(256)
        finally:
            s.close()
        return _sanitize_banner(data)
    except Exception:
        return ""


def port_scan(host, ports="21,22,80,443,8080,8443,3306,6379,27017", timeout_ms=600,
              allow_remote=None):
    """TCP connect 扫描，返回开放端口与服务猜测。"""
    ip = assert_target_allowed(host, allow_remote)
    host = _extract_host(host)
    port_list = parse_ports(ports)
    if not port_list:
        raise ValueError("端口列表为空或非法")
    timeout = max(0.05, timeout_ms / 1000.0)
    started = time.time()

    def _check(p):
        try:
            s = socket.create_connection((ip, p), timeout=timeout)
            s.close()
            banner = _grab_banner(ip, p, timeout)
            return p, True, banner
        except Exception:
            return p, False, ""

    open_list = []
    workers = min(100, max(1, len(port_list)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_check, p) for p in port_list]
        for f in as_completed(futs):
            p, ok, banner = f.result()
            if ok:
                open_list.append({
                    "port": p,
                    "service_guess": _guess_service(p, banner),
                    "banner": banner,
                })
    open_list.sort(key=lambda x: x["port"])
    elapsed = int((time.time() - started) * 1000)
    return {
        "host": host,
        "ip": ip,
        "scanned_port_count": len(port_list),
        "open_port_count": len(open_list),
        "open_ports": open_list,
        "duration_ms": elapsed,
        "说明": "open_ports 为可建立 TCP 连接的端口；service_guess 依据端口号与 banner 推测，banner 可能为空。",
    }


# ---------------------------------------------------------------------------
# 工具 2：HTTP 探测与安全响应头审计
# ---------------------------------------------------------------------------

SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS（强制 HTTPS）"),
    ("content-security-policy", "CSP（内容安全策略，缓解 XSS）"),
    ("x-frame-options", "X-Frame-Options（防点击劫持）"),
    ("x-content-type-options", "X-Content-Type-Options（防 MIME 嗅探）"),
    ("referrer-policy", "Referrer-Policy（控制 Referer 泄露）"),
]


def _audit_cookies(raw_headers):
    """检查 Set-Cookie 的 Secure / HttpOnly / SameSite 属性。"""
    cookies = []
    for k, v in raw_headers:
        if k.lower() != "set-cookie":
            continue
        name = v.split("=", 1)[0].strip()
        low = v.lower()
        cookies.append({
            "name": name,
            "secure": "secure" in low,
            "httponly": "httponly" in low,
            "samesite": bool(re.search(r"samesite\s*=", low)),
            "raw": v[:300],
        })
    return cookies


def http_probe(url, timeout_s=8, allow_remote=None):
    """请求 URL，返回状态码、响应头、标题与安全配置审计结果。"""
    timeout_s = max(1, min(int(timeout_s or 8), 60))
    assert_target_allowed(normalize_url(url), allow_remote)
    r = http_fetch(url, timeout=timeout_s)
    headers = r["headers"]
    audits = []
    for hname, hdesc in SECURITY_HEADERS:
        val = headers.get(hname)
        audits.append({
            "header": hname,
            "desc": hdesc,
            "present": bool(val),
            "value": val or "",
            "level": "info" if val else "low",
        })
    cookies = _audit_cookies(r["raw_headers"])
    cookie_issues = []
    for c in cookies:
        missing = []
        if not c["secure"]:
            missing.append("Secure")
        if not c["httponly"]:
            missing.append("HttpOnly")
        if not c["samesite"]:
            missing.append("SameSite")
        if missing:
            # 同一 Cookie 的多个缺失属性合并为一条，避免重复计分
            cookie_issues.append("%s 缺少 %s" % (c["name"], "、".join(missing)))
    return {
        "requested_url": r["requested_url"],
        "final_url": r["final_url"],
        "status_code": r["status"],
        "title": extract_title(r["text"]),
        "server": headers.get("server", ""),
        "x_powered_by": headers.get("x-powered-by", ""),
        "content_type": headers.get("content-type", ""),
        "content_length": headers.get("content-length", ""),
        "headers": headers,
        "security_headers_audit": audits,
        "cookies": cookies,
        "cookie_issues": cookie_issues,
        "说明": "security_headers_audit 中 present=false 表示缺失该安全响应头；cookies 逐项标注安全属性。",
    }


# ---------------------------------------------------------------------------
# 工具 3：敏感目录 / 文件扫描
# ---------------------------------------------------------------------------

DIR_WORDLIST = [
    ".git/HEAD", ".git/config", ".git/", ".svn/entries", ".svn/", ".hg/",
    ".env", ".env.bak", ".env.local", ".env.production", ".DS_Store",
    ".htaccess", ".htpasswd", ".idea/workspace.xml", ".vscode/settings.json",
    "config.php", "config.php.bak", "config.php~", "config.bak", "config.inc.php",
    "web.config", "wp-config.php", "wp-config.php.bak", "php.ini",
    "backup.zip", "backup.tar.gz", "backup.sql", "backup/", "db.sql", "dump.sql",
    "www.zip", "site.zip", "web.rar", "database.sql",
    "admin/", "admin.php", "administrator/", "admin/login.jsp", "manager/html",
    "login", "login.php", "login.jsp", "user/login",
    "phpinfo.php", "info.php", "test.php", "debug.php",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt",
    ".well-known/security.txt",
    "swagger-ui.html", "swagger-ui/", "swagger.json", "api/swagger.json",
    "openapi.json", "v2/api-docs", "api-docs", "graphql",
    "actuator", "actuator/env", "actuator/health", "actuator/heapdump",
    "actuator/mappings", "actuator/configprops",
    "server-status", "server-info", "nginx_status", "status",
    "console", "jenkins", "jenkins/script", "weblogic/", "console/login/LoginForm.jsp",
    "phpmyadmin/", "pma/", "adminer.php", "mysql/",
    "uploads/", "upload/", "files/", "logs/", "log/", "debug.log", "error.log",
    "WEB-INF/web.xml", "WEB-INF/", "META-INF/", "api/", "v1/", "v2/",
    "backup.rar", "old/", "temp/", "tmp/", "data/", "includes/", "setup.php",
]


def dir_scan(base_url, timeout_s=6, threads=20, allow_remote=None):
    """并发探测常见敏感路径，过滤与基线 404 相似的响应。"""
    timeout_s = max(1, min(int(timeout_s or 6), 60))
    workers = max(1, min(int(threads or 20), 100))
    base_url = normalize_url(base_url)
    assert_target_allowed(base_url, allow_remote)
    started = time.time()

    # 基线：随机不存在路径，用于识别软 404
    baseline_path = "__vulnscan_%d__" % int(time.time() * 1000 % 10 ** 8)
    try:
        b = http_fetch(dir_url(base_url, baseline_path), timeout=timeout_s)
        base_status, base_len = b["status"], b["body_length"]
    except Exception as e:
        raise ValueError("目标不可达：%s" % e)
    if base_status >= 500:
        raise ValueError("目标返回 %d，疑似不可用" % base_status)

    words = [w for w in DIR_WORDLIST if w]
    hits, errors = [], []

    def _probe(path):
        try:
            r = http_fetch(dir_url(base_url, path), timeout=timeout_s)
            return path, r["status"], r["body_length"], extract_title(r["text"]), None
        except Exception as e:
            return path, 0, 0, "", str(e)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_probe, w) for w in words]
        for f in as_completed(futs):
            path, status, blen, title, err = f.result()
            if err:
                errors.append({"path": path, "error": err})
                continue
            if status == 0:
                continue
            # 与基线相似（状态码相同且长度接近）则视为软 404
            len_tol = max(24, int(base_len * 0.02))
            if status == base_status and abs(blen - base_len) <= len_tol:
                continue
            if status == 404 or status >= 500:
                continue
            if status in (200, 204, 301, 302, 307, 308, 401, 403, 405):
                hits.append({"path": "/" + path.lstrip("/"), "status": status,
                             "length": blen, "title": title})
    hits.sort(key=lambda x: (x["status"], x["path"]))
    truncated = len(hits) > 100
    hits = hits[:100]
    return {
        "base_url": base_url,
        "baseline": {"status": base_status, "length": base_len,
                     "说明": "随机不存在路径的响应特征，用于过滤软 404"},
        "scanned_path_count": len(words),
        "hit_count": len(hits),
        "truncated": truncated,
        "duration_ms": int((time.time() - started) * 1000),
        "hits": hits,
        "errors": errors[:10],
        "说明": "hits 为疑似存在的敏感路径；状态码 401/403 往往代表存在但受限，200/30x 代表可直接访问。",
    }


# ---------------------------------------------------------------------------
# 工具 4：反射型 XSS 扫描
# ---------------------------------------------------------------------------

def _params_from_url(url):
    """从查询串中提取参数名（保持顺序、去重）。"""
    q = parse_qsl(urlsplit(normalize_url(url)).query, keep_blank_values=True)
    seen, out = set(), []
    for k, _ in q:
        if k not in seen:
            seen.add(k)
            out.append(k)
    return out


def _evidence(text, needle, span=60):
    """截取命中位置附近的上下文。"""
    idx = text.find(needle)
    if idx < 0:
        return ""
    lo = max(0, idx - span)
    hi = min(len(text), idx + len(needle) + span)
    return re.sub(r"\s+", " ", text[lo:hi]).strip()[:300]


def xss_scan(url, params=None, timeout_s=8, allow_remote=None):
    """向查询参数注入 XSS payload，检查是否原样未编码回显。"""
    url = normalize_url(url)
    timeout_s = max(1, min(int(timeout_s or 8), 60))
    assert_target_allowed(url, allow_remote)
    if params:
        names = [p for p in params if p]
    else:
        names = _params_from_url(url)
    if not names:
        return {
            "url": url, "tested_params": [], "finding_count": 0, "findings": [],
            "说明": "URL 中没有可测试的查询参数；请用 ?a=1 形式提供参数或手动指定 params。",
        }

    marker = "vz%06x" % (int(time.time() * 1000) % 0xFFFFFF)
    payloads = [
        marker + '"><svg/onload=alert(1)>',
        marker + "'><img src=x onerror=alert(1)>",
        marker + '"><script>alert(1)</script>',
    ]
    try:
        base = http_fetch(url, timeout=timeout_s)
    except Exception as e:
        raise ValueError("目标不可达：%s" % e)

    findings, errors = [], []
    for pname in names:
        tried = []
        for payload in payloads:
            poc = set_query_param(url, pname, payload)
            try:
                r = http_fetch(poc, timeout=timeout_s)
            except Exception as e:
                errors.append({"param": pname, "error": str(e)})
                continue
            body = r["text"]
            reflected = marker in body
            raw_hit = payload in body
            # 标记被反射但 payload 被编码/转义的情况
            encoded_hit = ("&lt;svg" in body) or ("%3Csvg" in body)
            tried.append({"payload": payload, "reflected": reflected, "raw": raw_hit})
            if raw_hit:
                findings.append({
                    "param": pname, "payload": payload, "poc_url": poc,
                    "risk": "high",
                    "reason": "payload 原样未编码回显，可执行脚本",
                    "evidence": _evidence(body, payload),
                    "status_code": r["status"],
                })
                break
            if reflected and encoded_hit:
                findings.append({
                    "param": pname, "payload": payload, "poc_url": poc,
                    "risk": "low",
                    "reason": "标记被反射但 HTML 已编码，无法直接执行，建议人工确认输出上下文",
                    "evidence": _evidence(body, marker),
                    "status_code": r["status"],
                })
                break
        if not findings or findings[-1]["param"] != pname:
            # 该参数未发现问题时，记录一次 low 级反射信息
            if any(t["reflected"] for t in tried):
                findings.append({
                    "param": pname, "payload": tried[0]["payload"],
                    "poc_url": set_query_param(url, pname, tried[0]["payload"]),
                    "risk": "low", "reason": "参数值被反射但未发现可利用的未编码 payload",
                    "evidence": "", "status_code": base["status"],
                })
    return {
        "url": url,
        "tested_params": names,
        "marker": marker,
        "finding_count": len(findings),
        "findings": findings,
        "errors": errors[:10],
        "说明": "risk=high 表示 payload 原样回显（可执行）；low 表示仅反射或已编码反射（不可直接执行）。poc_url 可直接复现。",
    }


# ---------------------------------------------------------------------------
# 工具 5：SQL 注入扫描（基于报错特征与引号配对差异）
# ---------------------------------------------------------------------------

SQL_ERROR_SIGNATURES = [
    (r"SQL syntax.*MySQL", "MySQL 语法错误"),
    (r"Warning.*\Wmysql_", "MySQL 警告泄露"),
    (r"valid MySQL result", "MySQL 结果错误"),
    (r"MySqlClient\.", ".NET MySQL 客户端异常"),
    (r"ORA-\d{4,5}", "Oracle ORA 错误"),
    (r"Oracle error", "Oracle 错误"),
    (r"SQLite/JDBCDriver", "SQLite JDBC 错误"),
    (r"SQLite\.Exception", "SQLite 异常"),
    (r"System\.Data\.SQLite\.SQLiteException", ".NET SQLite 异常"),
    (r"Microsoft SQL Native Client", "SQL Server 错误"),
    (r"ODBC SQL Server Driver", "ODBC SQL Server 错误"),
    (r"SQLServer JDBC Driver", "SQL Server JDBC 错误"),
    (r"Unclosed quotation mark", "SQL Server 未闭合引号"),
    (r"quoted string not properly terminated", "Oracle 未闭合引号"),
    (r"PostgreSQL.*ERROR", "PostgreSQL 错误"),
    (r"Warning.*\Wpg_", "PostgreSQL 警告泄露"),
    (r"valid PostgreSQL result", "PostgreSQL 结果错误"),
    (r"SQLSTATE\[", "SQLSTATE 错误码泄露"),
    (r"java\.sql\.SQLException", "Java SQL 异常"),
    (r"org\.hibernate", "Hibernate 异常"),
    (r"MyBatisSystemException", "MyBatis 异常"),
    (r"Incorrect syntax near", "SQL Server 语法错误"),
    (r"syntax error at or near", "PostgreSQL 语法错误"),
    (r"unterminated quoted string", "PostgreSQL 未闭合字符串"),
]


def _match_sql_error(text):
    for pat, desc in SQL_ERROR_SIGNATURES:
        m = re.search(pat, text, re.I)
        if m:
            return desc, m.group(0)
    return None, None


def sqli_scan(url, params=None, timeout_s=8, allow_remote=None):
    """注入引号类 payload，依据数据库报错特征与引号配对差异判断注入点。"""
    url = normalize_url(url)
    timeout_s = max(1, min(int(timeout_s or 8), 60))
    assert_target_allowed(url, allow_remote)
    if params:
        names = [p for p in params if p]
    else:
        names = _params_from_url(url)
    if not names:
        return {
            "url": url, "tested_params": [], "finding_count": 0, "findings": [],
            "说明": "URL 中没有可测试的查询参数；请用 ?id=1 形式提供参数或手动指定 params。",
        }
    try:
        base = http_fetch(url, timeout=timeout_s)
    except Exception as e:
        raise ValueError("目标不可达：%s" % e)
    base_len, base_status = base["body_length"], base["status"]

    findings, errors = [], []
    for pname in names:
        # 单引号 / 双引号 / 括号 / 注释绕过 / 配对引号
        probes = [
            ("'", "'", "单引号"),
            ("\"", '"', "双引号"),
            (")", ")", "右括号"),
            ("'-- -", "' AND '1'='1' -- -", "单引号+注释"),
            ("''", "''", "配对单引号（应无害）"),
        ]
        param_errors, anomalies = [], []
        for inj, _, label in probes:
            poc = set_query_param(url, pname, inj)
            try:
                r = http_fetch(poc, timeout=timeout_s)
            except Exception as e:
                errors.append({"param": pname, "error": str(e)})
                continue
            desc, snippet = _match_sql_error(r["text"])
            if desc:
                param_errors.append({
                    "injection": inj, "label": label, "error_type": desc,
                    "evidence": snippet, "poc_url": poc,
                    "status_code": r["status"],
                })
            else:
                delta = abs(r["body_length"] - base_len)
                if label != "配对单引号（应无害）" and (
                        r["status"] != base_status or delta > max(80, int(base_len * 0.05))):
                    anomalies.append({
                        "injection": inj, "label": label,
                        "length_delta": r["body_length"] - base_len,
                        "status_code": r["status"], "poc_url": poc,
                    })
        if param_errors:
            findings.append({
                "param": pname, "risk": "high",
                "reason": "注入引号触发数据库报错特征",
                "errors_found": param_errors,
                "poc_url": param_errors[0]["poc_url"],
            })
        elif anomalies:
            findings.append({
                "param": pname, "risk": "medium",
                "reason": "注入引号导致响应长度/状态明显变化（疑似注入，需人工确认）",
                "anomalies": anomalies,
                "poc_url": anomalies[0]["poc_url"],
            })
    return {
        "url": url,
        "tested_params": names,
        "baseline": {"status": base_status, "length": base_len},
        "finding_count": len(findings),
        "findings": findings,
        "errors": errors[:10],
        "说明": "risk=high 表示命中数据库报错特征（可直接确认）；medium 表示引号注入导致响应差异。未使用 sleep 盲注。",
    }


# ---------------------------------------------------------------------------
# 工具 6：综合扫描
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
_RISKY_PORTS = {21, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379,
                7001, 9200, 11211, 27017}
_HIGH_PATH_KW = [".git", ".env", "backup.zip", "backup.sql", "backup.tar.gz",
                 "dump.sql", "db.sql", ".zip", ".rar", ".tar.gz", "phpinfo",
                 "actuator/env", "actuator/heapdump", "config.php.bak",
                 "config.php~", "wp-config", "server-status", "server-info",
                 "WEB-INF", "jenkins/script", "console/login", "security.txt",
                 "swagger.json", "v2/api-docs", "graphql"]
_LOW_PATH_KW = ["admin", "login", "manager", "console", "phpmyadmin", "pma",
                "swagger", "api-docs", "actuator", "uploads", "files", "logs",
                "debug", "test.php", "setup.php", "info.php"]


def full_scan(url, ports="80,443,8080,8443", allow_remote=None):
    """综合扫描：http_probe + port_scan + dir_scan + xss_scan + sqli_scan。"""
    url = normalize_url(url)
    assert_target_allowed(url, allow_remote)
    findings, steps = [], {}
    probe = None

    # 1) HTTP 探测
    try:
        probe = http_probe(url, allow_remote=allow_remote)
        steps["http_probe"] = "ok"
        missing = [a["header"] for a in probe["security_headers_audit"] if not a["present"]]
        if missing:
            findings.append({"severity": "low", "category": "http_probe",
                             "title": "缺少安全响应头",
                             "detail": "、".join(missing), "evidence": ""})
        if probe["server"] or probe["x_powered_by"]:
            findings.append({"severity": "low", "category": "http_probe",
                             "title": "版本/中间件信息泄露",
                             "detail": "Server=%s; X-Powered-By=%s" % (
                                 probe["server"], probe["x_powered_by"]),
                             "evidence": ""})
        if probe["cookie_issues"]:
            # 全部 Cookie 的属性缺失合并为一条发现，避免按缺失属性重复计分
            findings.append({"severity": "medium", "category": "http_probe",
                             "title": "Cookie 安全属性缺失",
                             "detail": "；".join(probe["cookie_issues"]), "evidence": ""})
    except Exception as e:
        steps["http_probe"] = "failed: %s" % e

    # 2) 端口扫描（辅助信息）
    try:
        ps = port_scan(urlsplit(url).hostname or url, ports=ports,
                       allow_remote=allow_remote)
        steps["port_scan"] = "ok"
        for item in ps["open_ports"]:
            sev = "medium" if item["port"] in _RISKY_PORTS else "info"
            findings.append({"severity": sev, "category": "port_scan",
                             "title": "开放端口 %d (%s)" % (
                                 item["port"], item["service_guess"]),
                             "detail": item["banner"] or "无 banner",
                             "evidence": ""})
    except Exception as e:
        steps["port_scan"] = "failed: %s" % e

    # 3) 目录扫描
    try:
        ds = dir_scan(url, allow_remote=allow_remote)
        steps["dir_scan"] = "ok"
        for h in ds["hits"][:40]:
            path_low = h["path"].lower()
            if any(k in path_low for k in _HIGH_PATH_KW):
                sev = "high"
            elif any(k in path_low for k in _LOW_PATH_KW):
                sev = "low"
            else:
                sev = "info"
            findings.append({"severity": sev, "category": "dir_scan",
                             "title": "可访问敏感路径 %s" % h["path"],
                             "detail": "状态码 %d，长度 %d" % (h["status"], h["length"]),
                             "evidence": h["title"] or ""})
    except Exception as e:
        steps["dir_scan"] = "failed: %s" % e

    # 4) XSS
    try:
        xs = xss_scan(url, allow_remote=allow_remote)
        if xs["tested_params"]:
            steps["xss_scan"] = "ok"
            for f in xs["findings"]:
                findings.append({"severity": f["risk"], "category": "xss_scan",
                                 "title": "参数 %s 存在反射型 XSS 风险" % f["param"],
                                 "detail": f["reason"], "evidence": f["poc_url"]})
        else:
            # URL 无查询参数时没有测试点，不能标记为成功
            steps["xss_scan"] = "skipped: URL 无查询参数，无可测试注入点"
    except Exception as e:
        steps["xss_scan"] = "failed: %s" % e

    # 5) SQL 注入
    try:
        sq = sqli_scan(url, allow_remote=allow_remote)
        if sq["tested_params"]:
            steps["sqli_scan"] = "ok"
            for f in sq["findings"]:
                findings.append({"severity": f["risk"], "category": "sqli_scan",
                                 "title": "参数 %s 疑似 SQL 注入" % f["param"],
                                 "detail": f["reason"], "evidence": f["poc_url"]})
        else:
            steps["sqli_scan"] = "skipped: URL 无查询参数，无可测试注入点"
    except Exception as e:
        steps["sqli_scan"] = "failed: %s" % e

    findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 9))
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    # 目标不可达判定：两个核心步骤（HTTP 探测 / 目录探测）全部失败时整体置为 error
    core_steps = ("http_probe", "dir_scan")
    core_failed = all(str(steps.get(k, "")).lower().startswith("failed") for k in core_steps)
    result = {
        "target": url,
        "status": "error" if core_failed else "ok",
        "http_summary": None if probe is None else {
            "status_code": probe["status_code"], "final_url": probe["final_url"],
            "title": probe["title"], "server": probe["server"],
            "x_powered_by": probe["x_powered_by"],
        },
        "steps": steps,
        "severity_counts": counts,
        "total_findings": len(findings),
        "findings": findings,
        "说明": ("findings 已按 high>medium>low>info 排序；某一步骤失败会在 steps 中标注 failed，"
                 "无查询参数时标注 skipped；核心步骤全部失败时 status=error。"),
    }
    if core_failed:
        result["error"] = "目标不可达或核心步骤全部失败：%s" % "；".join(
            "%s（%s）" % (k, steps.get(k)) for k in core_steps)
    return result


# ---------------------------------------------------------------------------
# MCP 工具注册表
# ---------------------------------------------------------------------------

TOOLS = [
    {
        "name": "port_scan",
        "description": "TCP connect 端口扫描（并发线程池），支持 \"80,443\" 与 \"1-1024\" 混合范围，返回开放端口、服务猜测与 banner。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "目标主机名或 IP（可带 scheme）"},
                "ports": {"type": "string", "description": "端口表达式，如 \"21,22,80-90\"",
                          "default": "21,22,80,443,8080,8443,3306,6379,27017"},
                "timeout_ms": {"type": "integer", "description": "单端口连接超时（毫秒）",
                               "default": 600},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["host"],
        },
    },
    {
        "name": "http_probe",
        "description": "探测目标 URL 的状态码、最终 URL、响应头、页面标题、Server/X-Powered-By，审计安全响应头与 Cookie 属性。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL（缺少 scheme 时自动补 http://）"},
                "timeout_s": {"type": "integer", "description": "请求超时（秒）", "default": 8},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["url"],
        },
    },
    {
        "name": "dir_scan",
        "description": "并发探测约 100 条常见敏感路径（.git、.env、备份、actuator、swagger 等），按基线 404 过滤软 404，返回命中列表。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "目标基础 URL"},
                "timeout_s": {"type": "integer", "description": "单请求超时（秒）", "default": 6},
                "threads": {"type": "integer", "description": "并发线程数", "default": 20},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["base_url"],
        },
    },
    {
        "name": "xss_scan",
        "description": "对 URL 查询参数注入唯一标记 + SVG/IMG/SCRIPT payload，检测响应中原样未编码回显，给出 PoC URL 与风险等级。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "带查询参数的目标 URL，如 http://t/?q=1"},
                "params": {"type": "array", "items": {"type": "string"},
                           "description": "要测试的参数名列表，省略则自动提取"},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["url"],
        },
    },
    {
        "name": "sqli_scan",
        "description": "对参数注入单引号/双引号/括号/注释，匹配 MySQL、Oracle、SQLite、SQL Server、PostgreSQL 等报错特征，并用引号配对对比响应差异。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "带查询参数的目标 URL，如 http://t/?id=1"},
                "params": {"type": "array", "items": {"type": "string"},
                           "description": "要测试的参数名列表，省略则自动提取"},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["url"],
        },
    },
    {
        "name": "full_scan",
        "description": "综合扫描：http_probe + port_scan + dir_scan + xss_scan + sqli_scan，汇总按严重程度排序的发现清单；子步骤失败自动降级。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL"},
                "ports": {"type": "string", "description": "端口表达式",
                          "default": "80,443,8080,8443"},
                "allow_remote": {"type": "boolean",
                                 "description": "允许扫描公网目标（默认仅回环 / 私网）",
                                 "default": False},
            },
            "required": ["url"],
        },
    },
]

TOOL_FUNCS = {
    "port_scan": port_scan,
    "http_probe": http_probe,
    "dir_scan": dir_scan,
    "xss_scan": xss_scan,
    "sqli_scan": sqli_scan,
    "full_scan": full_scan,
}


# ---------------------------------------------------------------------------
# MCP 协议层（stdio，换行分隔 JSON，兼容 LSP Content-Length 帧）
# ---------------------------------------------------------------------------

def send_message(obj):
    """向 stdout 写一条 JSON 消息并刷新。"""
    data = json.dumps(obj, ensure_ascii=False) + "\n"
    sys.stdout.write(data)
    sys.stdout.flush()


def read_message(stream):
    """读取一条消息：支持 Content-Length 帧与按行 JSON。EOF 返回 None。"""
    line = stream.readline()
    if not line:
        return None
    stripped = line.strip()
    if stripped.lower().startswith(b"content-length:"):
        try:
            length = int(stripped.split(b":", 1)[1].strip())
        except (ValueError, IndexError):
            return ""
        # 读完剩余头部直到空行
        while True:
            hdr = stream.readline()
            if not hdr or hdr.strip() == b"":
                break
        body = b""
        while len(body) < length:
            chunk = stream.read(length - len(body))
            if not chunk:
                break
            body += chunk
        return body.decode("utf-8", "replace")
    if not stripped:
        return ""
    return stripped.decode("utf-8", "replace")


def handle_request(msg):
    """处理一条 JSON-RPC 消息，返回响应对象；通知返回 None。"""
    method = msg.get("method")
    msg_id = msg.get("id")
    is_notification = "id" not in msg
    params = msg.get("params") or {}

    if method == "initialize":
        version = params.get("protocolVersion") or "2024-11-05"
        return {
            "jsonrpc": "2.0", "id": msg_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        func = TOOL_FUNCS.get(name)
        if func is None:
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": "未知工具：%s" % name}],
                "isError": True,
            }}
        try:
            result = func(**args)
            text = json.dumps(result, ensure_ascii=False, indent=2)
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": text}], "isError": False}}
        except TypeError as e:
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": "参数错误：%s" % e}],
                "isError": True}}
        except Exception as e:
            log("tools/call %s 失败：%s" % (name, e))
            return {"jsonrpc": "2.0", "id": msg_id, "result": {
                "content": [{"type": "text", "text": "执行失败：%s" % e}],
                "isError": True}}
    # 未知方法：请求返回 -32601，通知静默忽略
    if is_notification:
        return None
    return {"jsonrpc": "2.0", "id": msg_id,
            "error": {"code": -32601, "message": "Method not found: %s" % method}}


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    log("vulnscan-mcp 启动，等待 stdio 请求")
    stream = sys.stdin.buffer
    while True:
        try:
            raw = read_message(stream)
        except Exception as e:
            log("读取输入失败：%s" % e)
            break
        if raw is None:
            break
        if raw.strip() == "":
            continue
        try:
            msg = json.loads(raw)
        except Exception as e:
            log("JSON 解析失败：%s" % e)
            send_message({"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32700, "message": "Parse error"}})
            continue
        try:
            resp = handle_request(msg)
        except Exception as e:
            log("处理请求异常：%s" % e)
            if "id" in msg:
                resp = {"jsonrpc": "2.0", "id": msg.get("id"),
                        "error": {"code": -32603, "message": "Internal error"}}
            else:
                resp = None
        if resp is not None:
            try:
                send_message(resp)
            except Exception as e:
                log("写出响应失败：%s" % e)
                break
    log("输入结束，进程退出")


if __name__ == "__main__":
    main()
