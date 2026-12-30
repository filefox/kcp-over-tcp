#!/usr/bin/env python3
"""One-click authenticated Cloudflare wildcard Worker deployer.

Uses only the Python 3 standard library (no third-party packages required).

Anti-fingerprint & security features enabled by default:
  - Neutral Worker name ("edge-gateway"), neutral customizable auth header
    ("X-Client-Signature"), and zero product-specific strings or error hints
    in the deployed Worker script.
  - Compact opaque 64-char base64url HMAC-SHA256 token (4B bucket + 12B nonce
    + 32B MAC, ±1 30s bucket tolerance) bound to method, hostname, and path.
  - Masked 8-hex subdomain encoding by default (IPv4 XOR SHA-256("hm-v1\\0"+token)[:4])
    so DNS/SNI labels look like ordinary opaque hashes instead of 1-2-3-4.
  - Uniform silent 404 Not Found response on every invalid/unauthorized request
    to eliminate probing oracles.
  - AUTH_TOKEN stored as a Cloudflare Worker secret binding (not hardcoded).
  - Auth header stripped before forwarding upstream; redirect: "manual".
  - Blocks loopback, private, link-local, CGNAT, and multicast IPv4 targets.
  - Uses --origin-dns-suffix nip.io by default to avoid Cloudflare Error 1003.

Required Cloudflare API Token permissions (minimum 4):
  - Zone -> Zone -> Read               (query Zone ID)
  - Zone -> DNS -> Edit                (create/update wildcard A record)
  - Zone -> Workers Routes -> Edit     (bind wildcard route to Worker)
  - Account -> Workers Scripts -> Edit (upload ES Module Worker script)
"""

import argparse
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

# ============ 用户配置区（也可通过命令行参数或环境变量传入） ============
API_TOKEN = ""                   # CF_API_TOKEN
ACCOUNT_ID = ""                  # CF_ACCOUNT_ID
DOMAIN = ""                      # CF_DOMAIN，例如 "xx.com"
AUTH_TOKEN = ""                  # CF_AUTH_TOKEN，留空则自动生成高强度随机密钥（推荐）
AUTH_HEADER = "X-Client-Signature"  # CF_AUTH_HEADER，自定义认证头名称（建议按用户定制）
HOST_FORMAT = "masked"           # CF_HOST_FORMAT: "masked"（默认 8 位随机感 hex）或 "dashed"（a-b-c-d）
WORKER_NAME = "edge-gateway"     # 自定义中性 Worker 名称
SUBDOMAIN_PREFIX = "*"           # "*" 为一级泛解析；若主域名已有二级业务可改为 "*.p" 等
ORIGIN_PROTOCOL = "http:"        # 回源协议: "http:"（需服务端 plain_http: true）或 "https:"
ORIGIN_PORT = ""                 # 可选回源端口，留空则沿用请求端口（如 443 / 8443）
ORIGIN_DNS_SUFFIX = "nip.io"     # 避免 CF Workers fetch(裸 IP) 触发 Error 1003；设为 "" 直连裸 IP
ALLOWED_PATH = "/api/v2/stream"  # 可选：仅允许转发的路径；设为 "" 不限制
ALLOWED_IPS = ""                 # 可选：允许回源的 IPv4 白名单，逗号分隔；留空允许所有公网 IPv4
# ========================================================================

BASE_URL = "https://api.cloudflare.com/client/v4"
HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def normalize_domain(domain: str) -> str:
    d = domain.strip().lower()
    while d.startswith("*."):
        d = d[2:]
    return d.strip(".")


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
    port_line = f'    targetUrl.port = "{port}";\n' if port else ""
    if suffix:
        target_host_expr = f'`${{parts.join("-")}}.{suffix}`'
    else:
        target_host_expr = "targetIP"

    return f"""const SIG_DOMAIN = "edge-gw-v1";
const MASK_DOMAIN = "hm-v1";
const BUCKET_SEC = 30;
const RAW_SIG_LEN = 48;
const HOST_FORMAT = "{fmt}";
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

async function decodeTargetParts(hostname, secret) {{
  if (HOST_FORMAT === "dashed") {{
    const m = hostname.match(/^(\\d{{1,3}})-(\\d{{1,3}})-(\\d{{1,3}})-(\\d{{1,3}})\\./);
    if (!m) return null;
    const parts = [m[1], m[2], m[3], m[4]].map(Number);
    return parts.some((n) => n < 0 || n > 255) ? null : parts;
  }}
  const m = hostname.match(/^([0-9a-f]{{8}})\\./i);
  if (!m) return null;
  const hex = m[1];
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(`${{MASK_DOMAIN}}\\0${{secret}}`)),
  );
  const parts = new Array(4);
  for (let i = 0; i < 4; i++) {{
    parts[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16) ^ digest[i];
  }}
  return parts;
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

    const parts = await decodeTargetParts(url.hostname, secret);
    if (!parts || isPrivateOrReserved(parts)) return notFound();

    const targetIP = parts.join(".");
    const allowedIPsRaw = env && typeof env.ALLOWED_IPS === "string" ? env.ALLOWED_IPS.trim() : "";
    if (allowedIPsRaw) {{
      const allowedSet = new Set(allowedIPsRaw.split(",").map((s) => s.trim()).filter(Boolean));
      if (!allowedSet.has(targetIP)) return notFound();
    }}

    const targetUrl = new URL(request.url);
    targetUrl.hostname = {target_host_expr};
    targetUrl.protocol = "{proto}";
{port_line}
    const newHeaders = new Headers(request.headers);
    newHeaders.delete(headerName);
    newHeaders.set("Host", targetIP);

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


def cf_request(api_token: str, method: str, path: str, data=None, headers=None):
    req_headers = {
        "Authorization": f"Bearer {api_token}",
        "Content-Type": "application/json",
    }
    if headers:
        req_headers.update(headers)

    body = None
    if data is not None:
        body = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")

    req = urllib.request.Request(
        f"{BASE_URL}{path}",
        data=body,
        headers=req_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"API 请求失败 [{e.code} {path}]: {err_body}") from e


def get_zone_id(api_token: str, domain: str) -> str:
    query = urllib.parse.urlencode({"name": domain})
    res = cf_request(api_token, "GET", f"/zones?{query}")
    results = res.get("result") or []
    if not results:
        raise RuntimeError(f"未找到域名 {domain}，请确认已添加到当前 Cloudflare 账户。")
    return results[0]["id"]


def ensure_wildcard_dns(api_token: str, zone_id: str, prefix: str, domain: str):
    full_name = f"{prefix}.{domain}"
    query = urllib.parse.urlencode({"type": "A", "name": full_name})
    res = cf_request(api_token, "GET", f"/zones/{zone_id}/dns_records?{query}")
    payload = {
        "type": "A",
        "name": prefix,
        "content": "192.0.2.1",  # RFC 5737 保留占位 IP
        "proxied": True,         # 必须开启小黄云以经过 CDN/Workers
        "ttl": 1,                # 1 代表 Auto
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


def parse_args():
    p = argparse.ArgumentParser(description="Deploy stealth authenticated Cloudflare wildcard Worker.")
    p.add_argument("--token", default=os.environ.get("CF_API_TOKEN", API_TOKEN), help="Cloudflare API Token")
    p.add_argument("--account-id", default=os.environ.get("CF_ACCOUNT_ID", ACCOUNT_ID), help="Cloudflare Account ID")
    p.add_argument("--domain", default=os.environ.get("CF_DOMAIN", DOMAIN), help="Managed base domain (e.g. xx.com)")
    p.add_argument("--auth-token", default=os.environ.get("CF_AUTH_TOKEN", AUTH_TOKEN), help="Shared HMAC secret (auto-generated if omitted)")
    p.add_argument("--auth-header", default=os.environ.get("CF_AUTH_HEADER", AUTH_HEADER), help='Custom auth header name (default "X-Client-Signature")')
    p.add_argument("--host-format", default=os.environ.get("CF_HOST_FORMAT", HOST_FORMAT), choices=["masked", "dashed"], help='Subdomain format: "masked" (opaque 8-hex, default) or "dashed" (a-b-c-d)')
    p.add_argument("--worker-name", default=os.environ.get("CF_WORKER_NAME", WORKER_NAME), help='Worker script name (default "edge-gateway")')
    p.add_argument("--prefix", default=os.environ.get("CF_SUBDOMAIN_PREFIX", SUBDOMAIN_PREFIX), help='Wildcard prefix (default "*")')
    p.add_argument("--origin-protocol", default=os.environ.get("CF_ORIGIN_PROTOCOL", ORIGIN_PROTOCOL), choices=["http:", "https:", "http", "https"], help="Worker origin protocol")
    p.add_argument("--origin-port", default=os.environ.get("CF_ORIGIN_PORT", ORIGIN_PORT), help="Optional origin port override (e.g. 80, 8080, 8443)")
    p.add_argument("--origin-dns-suffix", default=os.environ.get("CF_ORIGIN_DNS_SUFFIX", ORIGIN_DNS_SUFFIX), help='DNS suffix for origin IP to avoid CF Error 1003 (default "nip.io"; "" uses bare IP)')
    p.add_argument("--allowed-path", default=os.environ.get("CF_ALLOWED_PATH", ALLOWED_PATH), help='Restrict forwarded URL path (default "/api/v2/stream"; "" disables)')
    p.add_argument("--allowed-ips", default=os.environ.get("CF_ALLOWED_IPS", ALLOWED_IPS), help="Optional comma-separated IPv4 origin allowlist")
    p.add_argument("--dry-run", action="store_true", help="Print generated Worker script without calling Cloudflare API")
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
    account_id = args.account_id.strip()
    domain = normalize_domain(args.domain)
    prefix = args.prefix.strip().rstrip(".")
    auth_token = args.auth_token.strip() or secrets.token_urlsafe(32)
    auth_header = args.auth_header.strip() or "X-Client-Signature"
    if not HEADER_NAME_RE.match(auth_header):
        print(f"错误：无效的 --auth-header {auth_header!r}，仅允许 [A-Za-z0-9_-]。", file=sys.stderr)
        sys.exit(2)
    allowed_path = args.allowed_path.strip()
    if allowed_path and not allowed_path.startswith("/"):
        allowed_path = "/" + allowed_path
    allowed_ips = ",".join(s.strip() for s in args.allowed_ips.split(",") if s.strip())

    if not token or not account_id or not domain:
        print("错误：请提供 --token、--account-id 和 --domain（或设置环境变量 / 编辑脚本配置区）。", file=sys.stderr)
        sys.exit(2)

    print(f"开始自动配置 Cloudflare ({prefix}.{domain}, host_format={args.host_format})...")
    zone_id = get_zone_id(token, domain)
    print(f"[✓] 获取到 Zone ID: {zone_id}")

    ensure_wildcard_dns(token, zone_id, prefix, domain)
    upload_worker(token, account_id, args.worker_name, worker_code, auth_token, auth_header, allowed_path, allowed_ips)
    ensure_worker_route(token, zone_id, prefix, domain, args.worker_name)

    cf_domain = domain if prefix == "*" else f"{prefix.lstrip('*.')}.{domain}"
    print("\n全部配置完成！请妥善保存下方 auth_token（仅在部署输出中显示），并提醒用户可随时删除 Cloudflare API Token。")
    if allowed_path:
        print(f"路径限制已开启: ALLOWED_PATH={allowed_path}")
    if allowed_ips:
        print(f"源站白名单已开启: ALLOWED_IPS={allowed_ips}")
    print("客户端配置示例：")
    print(f"""
xhttp:
  path: "{allowed_path or '/api/v2/stream'}"
  cf_dynamic:
    enabled: true
    domain: "{cf_domain}"
    auth_token: "{auth_token}"
    auth_header: "{auth_header}"
    host_format: "{args.host_format}"
""")


if __name__ == "__main__":
    main()
