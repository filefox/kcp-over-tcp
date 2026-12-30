#!/usr/bin/env python3
"""One-click Cloudflare wildcard Worker deployer & manager (Python 3 stdlib only).

Features:
  - Auto-discovers Zone ID AND Account ID from domain (only --token + --domain required).
  - Pre-flight API Token check with clear permission diagnostics on 401/403.
  - Automatic retries with backoff on transient 429/5xx/network errors.
  - Optional interactive mode (uses getpass for token input when run in a TTY).
  - Zero product fingerprints in generated Worker JS: neutral name ("edge-gateway"),
    customizable/random auth header & path, keyed 8-hex masked subdomains, compact
    64-char base64url HMAC-SHA256, and uniform silent 404 Not Found on all failures.
  - Worker secret_text binding, redirect: "manual", private/reserved IPv4 blocking,
    optional ALLOWED_PATH / ALLOWED_IPS, and default --origin-dns-suffix nip.io
    to avoid Cloudflare Workers Error 1003 on bare IP fetch().
  - Built-in --verify (live unauthenticated 404 + optional signed origin check),
    --save-yaml (chmod 600), and --uninstall cleanup.

Required Cloudflare API Token permissions (minimum 4):
  - Zone -> Zone -> Read               (Zone ID & Account ID lookup)
  - Zone -> DNS -> Edit                (wildcard A record)
  - Zone -> Workers Routes -> Edit     (wildcard route binding)
  - Account -> Workers Scripts -> Edit (ES Module Worker + secret upload)
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

# ============ 用户配置区（也可通过命令行参数或环境变量传入） ============
API_TOKEN = ""                      # CF_API_TOKEN
ACCOUNT_ID = ""                     # CF_ACCOUNT_ID（留空则通过域名自动获取）
DOMAIN = ""                         # CF_DOMAIN，例如 "example.com"
AUTH_TOKEN = ""                     # CF_AUTH_TOKEN（留空自动生成 32 字节随机密钥）
AUTH_HEADER = "X-Client-Signature"  # CF_AUTH_HEADER（自定义中性认证头名称）
HOST_FORMAT = "masked"              # CF_HOST_FORMAT: "masked"（默认）或 "dashed"
WORKER_NAME = "edge-gateway"        # CF_WORKER_NAME（默认中性名称）
SUBDOMAIN_PREFIX = "*"              # CF_SUBDOMAIN_PREFIX（默认 "*"，一级泛解析）
ORIGIN_PROTOCOL = "https:"          # CF_ORIGIN_PROTOCOL: "https:"（默认）或 "http:"
ORIGIN_PORT = "8443"                # CF_ORIGIN_PORT（默认 8443；"" 沿用请求端口）
ORIGIN_DNS_SUFFIX = "nip.io"        # CF_ORIGIN_DNS_SUFFIX（规避 CF Error 1003；"" 为裸 IP）
ALLOWED_PATH = "/api/v2/stream"     # CF_ALLOWED_PATH（限制转发路径；"" 不限制）
ALLOWED_IPS = ""                    # CF_ALLOWED_IPS（逗号分隔源站 IPv4 白名单；"" 不限制）
ALLOWED_PORTS = ""                  # CF_ALLOWED_PORTS（逗号分隔端口/范围白名单；"" 不限制）
# ========================================================================

BASE_URL = "https://api.cloudflare.com/client/v4"
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
RANDOM_PATH_PREFIXES = ("/api/v1/sync-", "/assets/cache-", "/v2/events-", "/cdn/state-")
RANDOM_HEADER_PREFIXES = ("X-Trace-Sig-", "X-Edge-Token-", "X-App-Auth-", "X-Sync-Sig-")


def normalize_domain(domain: str) -> str:
    d = domain.strip().lower()
    while d.startswith("*."):
        d = d[2:]
    return d.strip(".")


def generate_random_path() -> str:
    return secrets.choice(RANDOM_PATH_PREFIXES) + secrets.token_hex(4)


def generate_random_header() -> str:
    return secrets.choice(RANDOM_HEADER_PREFIXES) + secrets.token_hex(2).upper()


def mask_ipv4_host(ip_str: str, token: str, domain: str, port: int = 0) -> str:
    octets = bytes(int(x) for x in ip_str.split("."))
    if port:
        raw = octets + struct.pack(">H", port)
        mask = hashlib.sha256(b"hm-v1\x00" + token.encode("utf-8")).digest()[:6]
    else:
        raw = octets
        mask = hashlib.sha256(b"hm-v1\x00" + token.encode("utf-8")).digest()[:4]
    masked = bytes(o ^ m for o, m in zip(raw, mask))
    return f"{masked.hex()}.{domain}"


def make_edge_sig(token: str, method: str, hostname: str, path: str) -> str:
    bucket = int(time.time()) // 30
    prefix16 = struct.pack(">I", bucket) + os.urandom(12)
    msg = (
        f"edge-gw-v1\x00{method.upper()}\x00{hostname.lower()}\x00{path}\x00".encode("utf-8")
        + prefix16
    )
    mac = hmac.new(token.encode("utf-8"), msg, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(prefix16 + mac).rstrip(b"=").decode("ascii")


def build_worker_code(
    origin_protocol: str,
    origin_port: str,
    origin_dns_suffix: str = "nip.io",
    host_format: str = "masked",
) -> str:
    proto = origin_protocol.strip().lower()
    if proto in ("http", "http:"):
        proto = "http:"
    elif proto in ("https", "https:"):
        proto = "https:"
    else:
        raise ValueError(f"Invalid origin_protocol: {origin_protocol!r} (expected 'http:' or 'https:')")

    port = origin_port.strip()
    if port:
        port_num = int(port)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"Invalid origin_port: {origin_port!r} (expected 1..65535)")
        port = str(port_num)

    fmt = host_format.strip().lower()
    if fmt not in ("masked", "dashed"):
        raise ValueError(f"Invalid host_format: {host_format!r} (expected 'masked' or 'dashed')")

    suffix = normalize_domain(origin_dns_suffix)
    target_host_expr = f'`${{parts.join("-")}}.{suffix}`' if suffix else "targetIP"

    return f"""const SIG_DOMAIN = "edge-gw-v1";
const MASK_DOMAIN = "hm-v1";
const BUCKET_SEC = 30;
const RAW_SIG_LEN = 48;
const HOST_FORMAT = "{fmt}";
const DEFAULT_ORIGIN_PORT = "{port}";
const CF_HTTPS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const CF_HTTP_PORTS = new Set([80, 8080, 8880, 2052, 2082, 2086, 2095]);
const enc = new TextEncoder();

function notFound() {{
  return new Response("Not Found", {{
    status: 404,
    headers: {{ "content-type": "text/plain; charset=utf-8" }},
  }});
}}

function b64urlToBytes(s) {{
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]{{64}}$/.test(s)) {{
    return null;
  }}
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {{
    out[i] = bin.charCodeAt(i);
  }}
  return out;
}}

function concatBytes(...arrays) {{
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {{
    out.set(a, off);
    off += a.length;
  }}
  return out;
}}

async function verifySig(secret, method, hostname, pathname, headerValue, nowSec) {{
  const raw = b64urlToBytes(headerValue);
  if (!raw || raw.length !== RAW_SIG_LEN) return false;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const bucket = view.getUint32(0, false);
  const curBucket = Math.floor(nowSec / BUCKET_SEC);
  if (bucket < curBucket - 1 || bucket > curBucket + 1) return false;

  const prefix = enc.encode(`${{SIG_DOMAIN}}\\0${{method.toUpperCase()}}\\0${{hostname.toLowerCase()}}\\0${{pathname}}\\0`);
  const msg = concatBytes(prefix, raw.subarray(0, 16));
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    {{ name: "HMAC", hash: "SHA-256" }},
    false,
    ["verify"],
  );
  return crypto.subtle.verify("HMAC", key, raw.subarray(16, 48), msg);
}}

async function decodeTarget(hostname, secret) {{
  if (HOST_FORMAT === "dashed") {{
    const m = hostname.match(/^(\\d{{1,3}})-(\\d{{1,3}})-(\\d{{1,3}})-(\\d{{1,3}})(?:-(\\d{{1,5}}))?\\./);
    if (!m) return null;
    const parts = [m[1], m[2], m[3], m[4]].map(Number);
    if (parts.some((n) => n < 0 || n > 255)) return null;
    let port = null;
    if (m[5] !== undefined) {{
      port = Number(m[5]);
      if (port < 1 || port > 65535) return null;
    }}
    return {{ parts, port }};
  }}
  const m = hostname.match(/^([0-9a-f]{{8}}(?:[0-9a-f]{{4}})?)\\./i);
  if (!m) return null;
  const hex = m[1];
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(`${{MASK_DOMAIN}}\\0${{secret}}`)),
  );
  const parts = new Array(4);
  for (let i = 0; i < 4; i++) {{
    parts[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16) ^ digest[i];
  }}
  let port = null;
  if (hex.length === 12) {{
    const hi = parseInt(hex.slice(8, 10), 16) ^ digest[4];
    const lo = parseInt(hex.slice(10, 12), 16) ^ digest[5];
    port = (hi << 8) | lo;
    if (port < 1 || port > 65535) return null;
  }}
  return {{ parts, port }};
}}

function isPortAllowed(port, rawList) {{
  if (!rawList) return true;
  for (const item of rawList.split(",")) {{
    const s = item.trim();
    if (!s) continue;
    const dash = s.indexOf("-");
    if (dash > 0) {{
      const lo = Number(s.slice(0, dash).trim());
      const hi = Number(s.slice(dash + 1).trim());
      if (port >= lo && port <= hi) return true;
    }} else if (Number(s) === port) {{
      return true;
    }}
  }}
  return false;
}}

function isPrivateOrReserved(parts) {{
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}}

export default {{
  async fetch(request, env) {{
    const secret = env && typeof env.AUTH_TOKEN === "string" ? env.AUTH_TOKEN.trim() : "";
    if (!secret) return notFound();

    const headerName =
      env && typeof env.AUTH_HEADER === "string" && env.AUTH_HEADER.trim()
        ? env.AUTH_HEADER.trim()
        : "X-Client-Signature";

    if (request.method !== "GET" && request.method !== "POST") return notFound();

    const url = new URL(request.url);
    const allowedPath = env && typeof env.ALLOWED_PATH === "string" ? env.ALLOWED_PATH.trim() : "";
    if (allowedPath && url.pathname !== allowedPath) return notFound();

    const sig = request.headers.get(headerName) || "";
    const nowSec = Math.floor(Date.now() / 1000);
    if (!(await verifySig(secret, request.method, url.hostname, url.pathname, sig, nowSec))) {{
      return notFound();
    }}

    const target = await decodeTarget(url.hostname, secret);
    if (!target || isPrivateOrReserved(target.parts)) return notFound();

    const {{ parts, port: encodedPort }} = target;
    const targetIP = parts.join(".");
    const allowedIPsRaw = env && typeof env.ALLOWED_IPS === "string" ? env.ALLOWED_IPS.trim() : "";
    if (allowedIPsRaw) {{
      const allowedSet = new Set(allowedIPsRaw.split(",").map((s) => s.trim()).filter(Boolean));
      if (!allowedSet.has(targetIP)) return notFound();
    }}

    const targetUrl = new URL(request.url);
    targetUrl.hostname = {target_host_expr};
    targetUrl.protocol = "{proto}";
    if (encodedPort !== null) {{
      targetUrl.port = String(encodedPort);
    }} else if (DEFAULT_ORIGIN_PORT) {{
      targetUrl.port = DEFAULT_ORIGIN_PORT;
    }}

    const allowedPortsRaw = env && typeof env.ALLOWED_PORTS === "string" ? env.ALLOWED_PORTS.trim() : "";
    let effPortNum = targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80;
    if (allowedPortsRaw) {{
      if (!isPortAllowed(effPortNum, allowedPortsRaw)) return notFound();
    }}
    const cfAllowed = targetUrl.protocol === "https:" ? CF_HTTPS_PORTS : CF_HTTP_PORTS;
    if (!cfAllowed.has(effPortNum)) {{
      targetUrl.protocol = "https:";
      targetUrl.port = DEFAULT_ORIGIN_PORT || "443";
    }}

    const newHeaders = new Headers(request.headers);
    newHeaders.delete(headerName);
    newHeaders.set("Host", targetUrl.port ? `${{targetIP}}:${{targetUrl.port}}` : targetIP);

    const newRequest = new Request(targetUrl, {{
      method: request.method,
      headers: newHeaders,
      body: request.body,
      redirect: "manual",
    }});

    return fetch(newRequest);
  }}
}};
"""


def cf_request(api_token: str, method: str, path: str, data=None, headers=None, allow_404: bool = False):
    req_headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }
    if headers:
        req_headers.update(headers)

    body = None
    if data is not None:
        body = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")

    last_err = None
    for attempt in range(3):
        req = urllib.request.Request(
            f"{BASE_URL}{path}",
            data=body,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            if allow_404 and e.code == 404:
                return None
            if e.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(1.0 * (attempt + 1))
                last_err = e
                continue
            hint = ""
            if e.code in (401, 403):
                hint = (
                    "\n请确认 API Token 具备以下 4 项最小权限：\n"
                    "  - Zone -> Zone -> Read\n"
                    "  - Zone -> DNS -> Edit\n"
                    "  - Zone -> Workers Routes -> Edit\n"
                    "  - Account -> Workers Scripts -> Edit"
                )
            raise RuntimeError(f"API 请求失败 [{e.code} {method} {path}]: {err_body}{hint}") from e
        except urllib.error.URLError as e:
            last_err = e
            if attempt < 2:
                time.sleep(1.0 * (attempt + 1))
                continue
            raise RuntimeError(f"网络请求失败 [{method} {path}]: {e}") from e
    raise RuntimeError(f"API 请求重试耗尽 [{method} {path}]: {last_err}")


def verify_api_token(api_token: str):
    res = cf_request(api_token, "GET", "/user/tokens/verify")
    status = (res.get("result") or {}).get("status")
    if status != "active":
        raise RuntimeError(f"API Token 状态异常: {status!r}")


def get_zone_and_account(api_token: str, domain: str, account_id: str):
    query = urllib.parse.urlencode({"name": domain})
    res = cf_request(api_token, "GET", f"/zones?{query}")
    results = res.get("result") or []
    if not results:
        raise RuntimeError(f"未找到域名 {domain}，请确认已托管到当前 Cloudflare 账户。")
    zone = results[0]
    zone_id = zone["id"]
    discovered_acct = (zone.get("account") or {}).get("id", "")
    acct_id = account_id.strip() or discovered_acct
    if not acct_id:
        raise RuntimeError("未能自动获取 Account ID，请通过 --account-id 手动指定。")
    return zone_id, acct_id


def ensure_wildcard_dns(api_token: str, zone_id: str, prefix: str, domain: str):
    full_name = f"{prefix}.{domain}"
    query = urllib.parse.urlencode({"type": "A", "name": full_name})
    res = cf_request(api_token, "GET", f"/zones/{zone_id}/dns_records?{query}")
    payload = {
        "type": "A",
        "name": prefix,
        "content": "192.0.2.1",
        "proxied": True,
        "ttl": 1,
    }
    existing = res.get("result") or []
    if existing:
        record_id = existing[0]["id"]
        cf_request(api_token, "PUT", f"/zones/{zone_id}/dns_records/{record_id}", payload)
        print(f"[✓] 已更新泛域名解析: {full_name} -> 192.0.2.1 (Proxied)")
    else:
        cf_request(api_token, "POST", f"/zones/{zone_id}/dns_records", payload)
        print(f"[✓] 已创建泛域名解析: {full_name} -> 192.0.2.1 (Proxied)")


def upload_worker(
    api_token: str,
    account_id: str,
    worker_name: str,
    code: str,
    auth_token: str,
    auth_header: str,
    allowed_path: str,
    allowed_ips: str,
    allowed_ports: str = "",
):
    boundary = f"----CFBoundary{uuid.uuid4().hex}"
    bindings = [
        {"type": "secret_text", "name": "AUTH_TOKEN", "text": auth_token},
        {"type": "plain_text", "name": "AUTH_HEADER", "text": auth_header},
    ]
    if allowed_path:
        bindings.append({"type": "plain_text", "name": "ALLOWED_PATH", "text": allowed_path})
    if allowed_ips:
        bindings.append({"type": "plain_text", "name": "ALLOWED_IPS", "text": allowed_ips})
    if allowed_ports:
        bindings.append({"type": "plain_text", "name": "ALLOWED_PORTS", "text": allowed_ports})

    metadata = json.dumps({
        "main_module": "worker.js",
        "compatibility_date": "2026-01-01",
        "bindings": bindings,
    })
    parts = [
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="metadata"\r\n'
        f"Content-Type: application/json\r\n\r\n"
        f"{metadata}\r\n",
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
        f"Content-Type: application/javascript+module\r\n\r\n"
        f"{code}\r\n",
        f"--{boundary}--\r\n",
    ]
    body = "".join(parts).encode("utf-8")
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    cf_request(
        api_token,
        "PUT",
        f"/accounts/{account_id}/workers/scripts/{worker_name}",
        data=body,
        headers=headers,
    )
    print(f"[✓] 已上传并部署 Worker: {worker_name}（AUTH_TOKEN 已作为 Secret 绑定）")


def ensure_worker_route(api_token: str, zone_id: str, prefix: str, domain: str, worker_name: str):
    pattern = f"{prefix}.{domain}/*"
    res = cf_request(api_token, "GET", f"/zones/{zone_id}/workers/routes")
    existing = next((r for r in (res.get("result") or []) if r.get("pattern") == pattern), None)
    payload = {"pattern": pattern, "script": worker_name}
    if existing:
        cf_request(api_token, "PUT", f"/zones/{zone_id}/workers/routes/{existing['id']}", payload)
        print(f"[✓] 已更新 Worker 路由: {pattern} -> {worker_name}")
    else:
        cf_request(api_token, "POST", f"/zones/{zone_id}/workers/routes", payload)
        print(f"[✓] 已绑定 Worker 路由: {pattern} -> {worker_name}")


def uninstall_resources(api_token: str, zone_id: str, account_id: str, prefix: str, domain: str, worker_name: str):
    pattern = f"{prefix}.{domain}/*"
    res = cf_request(api_token, "GET", f"/zones/{zone_id}/workers/routes")
    for r in res.get("result") or []:
        if r.get("pattern") == pattern:
            cf_request(api_token, "DELETE", f"/zones/{zone_id}/workers/routes/{r['id']}", allow_404=True)
            print(f"[✓] 已删除 Worker 路由: {pattern}")

    full_name = f"{prefix}.{domain}"
    query = urllib.parse.urlencode({"type": "A", "name": full_name})
    res = cf_request(api_token, "GET", f"/zones/{zone_id}/dns_records?{query}")
    for rec in res.get("result") or []:
        if rec.get("content") == "192.0.2.1":
            cf_request(api_token, "DELETE", f"/zones/{zone_id}/dns_records/{rec['id']}", allow_404=True)
            print(f"[✓] 已删除泛域名占位记录: {full_name}")

    cf_request(api_token, "DELETE", f"/accounts/{account_id}/workers/scripts/{worker_name}", allow_404=True)
    print(f"[✓] 已删除 Worker 脚本: {worker_name}")


def verify_live_worker(domain: str, prefix: str, auth_token: str, auth_header: str, allowed_path: str, host_format: str, test_ip: str = ""):
    base_domain = domain if prefix == "*" else f"{prefix.lstrip('*.')}.{domain}"
    path = allowed_path or "/api/v2/stream"
    probe_host = f"{secrets.token_hex(4)}.{base_domain}"
    url = f"https://{probe_host}{path}"
    print(f"\n开始探测线上 Worker（等待边缘传播）: {url}")

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)

    def _get(u: str, hdrs: dict):
        req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0", **hdrs})
        try:
            with opener.open(req, timeout=15) as r:
                return r.status, r.read().decode("utf-8", errors="replace")[:120]
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", errors="replace")[:120]

    # Wait briefly for route/DNS propagation.
    status, body = None, ""
    for _ in range(4):
        try:
            status, body = _get(url, {})
            if status == 404 and body == "Not Found":
                break
        except Exception as e:
            body = str(e)
        time.sleep(3)
    if status == 404 and body == "Not Found":
        print("[✓] 无认证探测返回统一静默 404 Not Found")
    else:
        print(f"[!] 无认证探测异常: status={status} body={body!r}（可能仍在传播中，稍后重试）")

    if test_ip:
        test_host, test_port = (test_ip.rsplit(":", 1)[0], int(test_ip.rsplit(":", 1)[1])) if ":" in test_ip else (test_ip, 0)
        if host_format == "dashed":
            dashed = test_host.replace(".", "-")
            signed_host = f"{dashed}-{test_port}.{base_domain}" if test_port else f"{dashed}.{base_domain}"
        else:
            signed_host = mask_ipv4_host(test_host, auth_token, base_domain, test_port)
        sig = make_edge_sig(auth_token, "GET", signed_host, path)
        st2, b2 = _get(f"https://{signed_host}{path}", {auth_header: sig})
        print(f"[i] 已签名测试 ({test_ip} -> {signed_host}): status={st2} body={b2!r}")


def build_cf_override_url(
    cf_domain: str,
    auth_token: str,
    auth_header: str,
    host_format: str,
    path: str,
    preferred_ips: str = "",
) -> str:
    tok = urllib.parse.quote(auth_token.strip(), safe="-_.~")
    params = []
    if auth_header and auth_header != "X-Client-Signature":
        params.append(("hdr", auth_header))
    if host_format and host_format != "masked":
        params.append(("fmt", host_format))
    if path and path != "/api/v2/stream":
        params.append(("path", path))
    prefs = ",".join(s.strip() for s in preferred_ips.split(",") if s.strip())
    if prefs:
        params.append(("ips", prefs))
    base = f"kot-cf://{tok}@{cf_domain}"
    if params:
        return f"{base}?{urllib.parse.urlencode(params)}"
    return base


def render_yaml_snippet(
    cf_domain: str,
    auth_token: str,
    auth_header: str,
    host_format: str,
    path: str,
    preferred_ips: str = "",
) -> str:
    prefs = [s.strip() for s in preferred_ips.split(",") if s.strip()]
    if prefs:
        pref_line = "    preferred_ips: [" + ", ".join(json.dumps(p) for p in prefs) + "]"
    else:
        pref_line = '    # preferred_ips: ["saas.sin.fan"]'
    return f"""xhttp:
  path: "{path}"
  plain_http: false
  insecure_skip_verify: true
  cf_dynamic:
    enabled: true
    domain: "{cf_domain}"
    auth_token: "{auth_token}"
    auth_header: "{auth_header}"
    host_format: "{host_format}"
{pref_line}
    # auto_select_ip: true
"""


def parse_args():
    p = argparse.ArgumentParser(description="Deploy/verify/uninstall authenticated Cloudflare wildcard Worker.")
    p.add_argument("--token", default=os.environ.get("CF_API_TOKEN", API_TOKEN), help="Cloudflare API Token")
    p.add_argument("--account-id", default=os.environ.get("CF_ACCOUNT_ID", ACCOUNT_ID), help="Cloudflare Account ID (auto-discovered if omitted)")
    p.add_argument("--domain", default=os.environ.get("CF_DOMAIN", DOMAIN), help="Managed base domain (e.g. example.com)")
    p.add_argument("--auth-token", default=os.environ.get("CF_AUTH_TOKEN", AUTH_TOKEN), help="Shared HMAC secret (auto-generated if omitted)")
    p.add_argument("--auth-header", default=os.environ.get("CF_AUTH_HEADER", AUTH_HEADER), help='Custom auth header name (default "X-Client-Signature")')
    p.add_argument("--random-header", action="store_true", help="Generate a random neutral auth header name")
    p.add_argument("--host-format", default=os.environ.get("CF_HOST_FORMAT", HOST_FORMAT), choices=["masked", "dashed"], help='Subdomain format (default "masked")')
    p.add_argument("--worker-name", default=os.environ.get("CF_WORKER_NAME", WORKER_NAME), help='Worker script name (default "edge-gateway")')
    p.add_argument("--prefix", default=os.environ.get("CF_SUBDOMAIN_PREFIX", SUBDOMAIN_PREFIX), help='Wildcard prefix (default "*")')
    p.add_argument("--origin-protocol", default=os.environ.get("CF_ORIGIN_PROTOCOL", ORIGIN_PROTOCOL), choices=["http:", "https:", "http", "https"], help="Worker origin protocol")
    p.add_argument("--origin-port", default=os.environ.get("CF_ORIGIN_PORT", ORIGIN_PORT), help="Optional origin port override")
    p.add_argument("--origin-dns-suffix", default=os.environ.get("CF_ORIGIN_DNS_SUFFIX", ORIGIN_DNS_SUFFIX), help='Origin DNS suffix to avoid CF Error 1003 (default "nip.io"; "" for raw IP)')
    p.add_argument("--allowed-path", default=os.environ.get("CF_ALLOWED_PATH", ALLOWED_PATH), help='Restrict forwarded URL path (default "/api/v2/stream"; "" disables)')
    p.add_argument("--random-path", action="store_true", help="Generate a random neutral ALLOWED_PATH")
    p.add_argument("--allowed-ips", default=os.environ.get("CF_ALLOWED_IPS", ALLOWED_IPS), help="Optional comma-separated IPv4 origin allowlist")
    p.add_argument("--allowed-ports", default=os.environ.get("CF_ALLOWED_PORTS", ALLOWED_PORTS), help="Optional comma-separated origin port/range allowlist (e.g. 8080,8000-9000)")
    p.add_argument("--preferred-ips", default=os.environ.get("CF_PREFERRED_IPS", ""), help="Optional comma-separated preferred CF edge IPs/domains for exported URL/YAML")
    p.add_argument("--save-yaml", default="", help="Write ready-to-use client YAML snippet (chmod 600)")
    p.add_argument("--verify", action="store_true", help="Probe deployed Worker to confirm unauthenticated 404")
    p.add_argument("--test-ip", default="", help="Optional public IPv4 (or IPv4:port) to test signed forwarding with --verify")
    p.add_argument("--uninstall", action="store_true", help="Remove Worker route, placeholder wildcard DNS record, and Worker script")
    p.add_argument("--dry-run", action="store_true", help="Print generated Worker JS without calling Cloudflare API")
    return p.parse_args()


def main():
    args = parse_args()
    worker_code = build_worker_code(
        args.origin_protocol,
        args.origin_port,
        args.origin_dns_suffix,
        args.host_format,
    )
    if args.dry_run:
        print(worker_code)
        return

    token = args.token.strip()
    domain = normalize_domain(args.domain)
    if sys.stdin.isatty():
        if not token:
            token = getpass.getpass("Cloudflare API Token: ").strip()
        if not domain:
            domain = normalize_domain(input("Cloudflare 主域名 (例如 example.com): "))

    if not token or not domain:
        print("错误：请提供 --token 和 --domain（或设置 CF_API_TOKEN / CF_DOMAIN）。", file=sys.stderr)
        sys.exit(2)

    prefix = args.prefix.strip().rstrip(".")
    verify_api_token(token)
    print("[✓] API Token 验证通过")

    zone_id, account_id = get_zone_and_account(token, domain, args.account_id)
    print(f"[✓] 获取到 Zone ID: {zone_id} / Account ID: {account_id}")

    if args.uninstall:
        uninstall_resources(token, zone_id, account_id, prefix, domain, args.worker_name)
        print("\n清理完成！")
        return

    auth_token = args.auth_token.strip() or secrets.token_urlsafe(32)
    auth_header = generate_random_header() if args.random_header else (args.auth_header.strip() or "X-Client-Signature")
    if not HEADER_NAME_RE.match(auth_header):
        print(f"错误：无效的 --auth-header {auth_header!r}，仅允许 [A-Za-z0-9_-]。", file=sys.stderr)
        sys.exit(2)

    allowed_path = generate_random_path() if args.random_path else args.allowed_path.strip()
    if allowed_path and not allowed_path.startswith("/"):
        allowed_path = "/" + allowed_path
    allowed_ips = ",".join(s.strip() for s in args.allowed_ips.split(",") if s.strip())
    allowed_ports = ",".join(s.strip() for s in args.allowed_ports.split(",") if s.strip())

    print(f"开始部署 ({prefix}.{domain}, worker={args.worker_name}, host_format={args.host_format})...")
    ensure_wildcard_dns(token, zone_id, prefix, domain)
    upload_worker(token, account_id, args.worker_name, worker_code, auth_token, auth_header, allowed_path, allowed_ips, allowed_ports)
    ensure_worker_route(token, zone_id, prefix, domain, args.worker_name)

    cf_domain = domain if prefix == "*" else f"{prefix.lstrip('*.')}.{domain}"
    eff_path = allowed_path or "/api/v2/stream"
    preferred_ips = ",".join(s.strip() for s in args.preferred_ips.split(",") if s.strip())
    override_url = build_cf_override_url(cf_domain, auth_token, auth_header, args.host_format, eff_path, preferred_ips)
    snippet = render_yaml_snippet(cf_domain, auth_token, auth_header, args.host_format, eff_path, preferred_ips)

    if args.save_yaml:
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        fd = os.open(args.save_yaml, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(snippet)
        print(f"[✓] 已保存客户端配置片段: {args.save_yaml} (chmod 600)")

    if args.verify:
        verify_live_worker(domain, prefix, auth_token, auth_header, allowed_path, args.host_format, args.test_ip)

    print("\n全部配置完成！请妥善保存下方 auth_token，并可在不再需要更新时删除 Cloudflare API Token。")
    if allowed_path:
        print(f"路径限制: ALLOWED_PATH={allowed_path}")
    if allowed_ips:
        print(f"源站白名单: ALLOWED_IPS={allowed_ips}")
    if allowed_ports:
        print(f"端口白名单: ALLOWED_PORTS={allowed_ports}")
    print(f"\n快速覆盖配置 URL（kot-cf://）：\n  {override_url}")
    print(f"\n客户端一键导入命令：\n  kot cf-import -c /etc/kot/client.yaml '{override_url}'")
    print(f"  # 或直接叠加到 kot:// 启动：\n  kot run --cf '{override_url}' '<kot://...>'")
    print("\n客户端配置（单域名）：\n" + snippet)
    print(f"""多域名容灾池条目（追加到 xhttp.cf_dynamic.domains）：
      - domain: "{cf_domain}"
        auth_token: "{auth_token}"
        auth_header: "{auth_header}"
        host_format: "{args.host_format}"
""")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"[✗] {exc}", file=sys.stderr)
        sys.exit(1)
