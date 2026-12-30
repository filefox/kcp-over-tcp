#!/usr/bin/env bash
# One-click Cloudflare wildcard Worker deployer & manager (pure Bash + curl + openssl).
# No Python or jq required (uses jq automatically if installed, otherwise pure POSIX fallback).
#
# Required Cloudflare API Token permissions (minimum 4):
#   - Zone -> Zone -> Read               (Zone ID & Account ID lookup)
#   - Zone -> DNS -> Edit                (wildcard A record)
#   - Zone -> Workers Routes -> Edit     (wildcard route binding)
#   - Account -> Workers Scripts -> Edit (ES Module Worker + secret upload)

set -euo pipefail

# ============ 用户配置区（也可通过命令行参数或环境变量传入） ============
API_TOKEN="${CF_API_TOKEN:-}"
ACCOUNT_ID="${CF_ACCOUNT_ID:-}"            # 留空则通过域名自动获取
DOMAIN="${CF_DOMAIN:-}"                    # 例如 "example.com"
AUTH_TOKEN="${CF_AUTH_TOKEN:-}"            # 留空自动生成 32 字节随机密钥
AUTH_HEADER="${CF_AUTH_HEADER:-X-Client-Signature}"
HOST_FORMAT="${CF_HOST_FORMAT:-masked}"    # masked（默认）或 dashed
WORKER_NAME="${CF_WORKER_NAME:-edge-gateway}"
SUBDOMAIN_PREFIX="${CF_SUBDOMAIN_PREFIX:-*}"
ORIGIN_PROTOCOL="${CF_ORIGIN_PROTOCOL:-https:}"
ORIGIN_PORT="${CF_ORIGIN_PORT:-8443}"      # 默认 8443（留空沿用请求端口）
ORIGIN_DNS_SUFFIX="${CF_ORIGIN_DNS_SUFFIX:-nip.io}"  # 规避 CF Error 1003；"" 为裸 IP
ALLOWED_PATH="${CF_ALLOWED_PATH-/api/v2/stream}"     # "" 不限制
ALLOWED_IPS="${CF_ALLOWED_IPS:-}"          # 逗号分隔 IPv4 白名单；"" 不限制
ALLOWED_PORTS="${CF_ALLOWED_PORTS:-}"      # 逗号分隔端口/范围白名单（如 8080,8443 或 8000-9000）；"" 不限制
PREFERRED_IPS="${CF_PREFERRED_IPS:-}"      # 可选，逗号分隔优选 IP/域名，写入导出链接/YAML
# ========================================================================

BASE_URL="https://api.cloudflare.com/client/v4"
HEADER_NAME_RE='^[A-Za-z0-9_-]{1,64}$'
RANDOM_HEADER=0
RANDOM_PATH=0
SAVE_YAML=""
DO_VERIFY=0
TEST_IP=""
DO_UNINSTALL=0
DRY_RUN=0
HAS_JQ=0
command -v jq >/dev/null 2>&1 && HAS_JQ=1

TMPDIR_WORK=""
cleanup_tmp() {
  if [ -n "$TMPDIR_WORK" ] && [ -d "$TMPDIR_WORK" ]; then
    rm -rf "$TMPDIR_WORK"
  fi
}
trap cleanup_tmp EXIT

usage() {
  cat <<'EOF'
Usage: scripts/cf-worker-deploy.sh [options]

Options:
  --token <token>              Cloudflare API Token (env: CF_API_TOKEN)
  --account-id <id>            Cloudflare Account ID (auto-discovered if omitted)
  --domain <domain>            Managed base domain, e.g. example.com (env: CF_DOMAIN)
  --auth-token <secret>        Shared HMAC secret (auto-generated if omitted)
  --auth-header <name>         Custom auth header name (default: X-Client-Signature)
  --random-header              Generate a random neutral auth header name
  --host-format <masked|dashed> Subdomain encoding (default: masked)
  --worker-name <name>         Worker script name (default: edge-gateway)
  --prefix <prefix>            Wildcard prefix (default: *)
  --origin-protocol <http:|https:> Origin protocol (default: https:)
  --origin-port <port>         Default origin port when subdomain omits port (default: 8443, 1..65535)
  --origin-dns-suffix <suffix> Origin DNS suffix to avoid Error 1003 (default: nip.io; "" for raw IP)
  --allowed-path <path>        Restrict forwarded path (default: /api/v2/stream; "" disables)
  --random-path                Generate a random neutral ALLOWED_PATH
  --allowed-ips <list>         Optional comma-separated IPv4 origin allowlist
  --allowed-ports <list>       Optional comma-separated origin port/range allowlist (e.g. 8080,8000-9000)
  --preferred-ips <list>       Optional comma-separated preferred CF edge IPs/domains for exported URL/YAML
  --save-yaml <path>           Save client YAML snippet (chmod 600)
  --verify                     Probe deployed Worker to confirm unauthenticated 404
  --test-ip <ipv4[:port]>      Optional public IPv4 (or IPv4:port) for signed check with --verify
  --uninstall                  Remove Worker route, placeholder DNS record (192.0.2.1), and Worker
  --dry-run                    Print generated Worker JS without calling Cloudflare API
  -h, --help                   Show this help message
EOF
}

die() {
  printf '[✗] %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少依赖命令: $1"
}

normalize_domain() {
  local d
  d="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  while [[ "$d" == '*.'* ]]; do
    d="${d#\*.}"
  done
  d="$(printf '%s' "$d" | sed 's/^\.*//;s/\.*$//')"
  printf '%s' "$d"
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

rand_hex() {
  openssl rand -hex "$1"
}

rand_b64url() {
  openssl rand -base64 "$1" | tr -d '\r\n=' | tr '+/' '-_'
}

generate_random_path() {
  local prefixes=("/api/v1/sync-" "/assets/cache-" "/v2/events-" "/cdn/state-")
  local idx=$(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % ${#prefixes[@]} ))
  printf '%s%s' "${prefixes[$idx]}" "$(rand_hex 4)"
}

generate_random_header() {
  local prefixes=("X-Trace-Sig-" "X-Edge-Token-" "X-App-Auth-" "X-Sync-Sig-")
  local idx=$(( $(od -An -N1 -tu1 /dev/urandom | tr -d ' ') % ${#prefixes[@]} ))
  local suffix
  suffix="$(rand_hex 2 | tr '[:lower:]' '[:upper:]')"
  printf '%s%s' "${prefixes[$idx]}" "$suffix"
}

build_worker_code() {
  local proto suffix default_port target_host_expr
  proto="$(printf '%s' "$ORIGIN_PROTOCOL" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
  case "$proto" in
    http|http:) proto="http:" ;;
    https|https:) proto="https:" ;;
    *) die "无效的 --origin-protocol: $ORIGIN_PROTOCOL（应为 http: 或 https:）" ;;
  esac

  default_port=""
  if [ -n "$ORIGIN_PORT" ]; then
    [[ "$ORIGIN_PORT" =~ ^[0-9]+$ ]] && [ "$ORIGIN_PORT" -ge 1 ] && [ "$ORIGIN_PORT" -le 65535 ] \
      || die "无效的 --origin-port: $ORIGIN_PORT（应为 1..65535）"
    default_port="$ORIGIN_PORT"
  fi

  case "$HOST_FORMAT" in
    masked|dashed) ;;
    *) die "无效的 --host-format: $HOST_FORMAT（应为 masked 或 dashed）" ;;
  esac

  suffix="$(normalize_domain "$ORIGIN_DNS_SUFFIX")"
  if [ -n "$suffix" ]; then
    target_host_expr="\`\${parts.join(\"-\")}.${suffix}\`"
  else
    target_host_expr="targetIP"
  fi

  cat <<EOF
const SIG_DOMAIN = "edge-gw-v1";
const MASK_DOMAIN = "hm-v1";
const BUCKET_SEC = 30;
const RAW_SIG_LEN = 48;
const HOST_FORMAT = "${HOST_FORMAT}";
const DEFAULT_ORIGIN_PORT = "${default_port}";
const CF_HTTPS_PORTS = new Set([443, 2053, 2083, 2087, 2096, 8443]);
const CF_HTTP_PORTS = new Set([80, 8080, 8880, 2052, 2082, 2086, 2095]);
const enc = new TextEncoder();

function notFound() {
  return new Response("Not Found", {
    status: 404,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

function b64urlToBytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]{64}$/.test(s)) {
    return null;
  }
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

async function verifySig(secret, method, hostname, pathname, headerValue, nowSec) {
  const raw = b64urlToBytes(headerValue);
  if (!raw || raw.length !== RAW_SIG_LEN) return false;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const bucket = view.getUint32(0, false);
  const curBucket = Math.floor(nowSec / BUCKET_SEC);
  if (bucket < curBucket - 1 || bucket > curBucket + 1) return false;

  const prefix = enc.encode(\`\${SIG_DOMAIN}\\0\${method.toUpperCase()}\\0\${hostname.toLowerCase()}\\0\${pathname}\\0\`);
  const msg = concatBytes(prefix, raw.subarray(0, 16));
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify("HMAC", key, raw.subarray(16, 48), msg);
}

async function decodeTarget(hostname, secret) {
  if (HOST_FORMAT === "dashed") {
    const m = hostname.match(/^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?:-(\d{1,5}))?\./);
    if (!m) return null;
    const parts = [m[1], m[2], m[3], m[4]].map(Number);
    if (parts.some((n) => n < 0 || n > 255)) return null;
    let port = null;
    if (m[5] !== undefined) {
      port = Number(m[5]);
      if (port < 1 || port > 65535) return null;
    }
    return { parts, port };
  }
  const m = hostname.match(/^([0-9a-f]{8}(?:[0-9a-f]{4})?)\./i);
  if (!m) return null;
  const hex = m[1];
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(\`\${MASK_DOMAIN}\\0\${secret}\`)),
  );
  const parts = new Array(4);
  for (let i = 0; i < 4; i++) {
    parts[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16) ^ digest[i];
  }
  let port = null;
  if (hex.length === 12) {
    const hi = parseInt(hex.slice(8, 10), 16) ^ digest[4];
    const lo = parseInt(hex.slice(10, 12), 16) ^ digest[5];
    port = (hi << 8) | lo;
    if (port < 1 || port > 65535) return null;
  }
  return { parts, port };
}

function isPortAllowed(port, rawList) {
  if (!rawList) return true;
  for (const item of rawList.split(",")) {
    const s = item.trim();
    if (!s) continue;
    const dash = s.indexOf("-");
    if (dash > 0) {
      const lo = Number(s.slice(0, dash).trim());
      const hi = Number(s.slice(dash + 1).trim());
      if (port >= lo && port <= hi) return true;
    } else if (Number(s) === port) {
      return true;
    }
  }
  return false;
}

function isPrivateOrReserved(parts) {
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
}

export default {
  async fetch(request, env) {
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
    if (!(await verifySig(secret, request.method, url.hostname, url.pathname, sig, nowSec))) {
      return notFound();
    }

    const target = await decodeTarget(url.hostname, secret);
    if (!target || isPrivateOrReserved(target.parts)) return notFound();

    const { parts, port: encodedPort } = target;
    const targetIP = parts.join(".");
    const allowedIPsRaw = env && typeof env.ALLOWED_IPS === "string" ? env.ALLOWED_IPS.trim() : "";
    if (allowedIPsRaw) {
      const allowedSet = new Set(allowedIPsRaw.split(",").map((s) => s.trim()).filter(Boolean));
      if (!allowedSet.has(targetIP)) return notFound();
    }

    const targetUrl = new URL(request.url);
    targetUrl.hostname = ${target_host_expr};
    targetUrl.protocol = "${proto}";
    if (encodedPort !== null) {
      targetUrl.port = String(encodedPort);
    } else if (DEFAULT_ORIGIN_PORT) {
      targetUrl.port = DEFAULT_ORIGIN_PORT;
    }

    const allowedPortsRaw = env && typeof env.ALLOWED_PORTS === "string" ? env.ALLOWED_PORTS.trim() : "";
    let effPortNum = targetUrl.port ? Number(targetUrl.port) : targetUrl.protocol === "https:" ? 443 : 80;
    if (allowedPortsRaw) {
      if (!isPortAllowed(effPortNum, allowedPortsRaw)) return notFound();
    }
    const cfAllowed = targetUrl.protocol === "https:" ? CF_HTTPS_PORTS : CF_HTTP_PORTS;
    if (!cfAllowed.has(effPortNum)) {
      targetUrl.protocol = "https:";
      targetUrl.port = DEFAULT_ORIGIN_PORT || "443";
    }

    const newHeaders = new Headers(request.headers);
    newHeaders.delete(headerName);
    newHeaders.set("Host", targetUrl.port ? \`\${targetIP}:\${targetUrl.port}\` : targetIP);

    const newRequest = new Request(targetUrl, {
      method: request.method,
      headers: newHeaders,
      body: request.body,
      redirect: "manual",
    });

    return fetch(newRequest);
  }
};
EOF
}

# JSON helpers (prefer jq when installed; fall back to flat-object POSIX parsing).
json_get_str() {
  local json="$1" key="$2"
  if [ "$HAS_JQ" -eq 1 ]; then
    printf '%s' "$json" | jq -r "$key // empty" 2>/dev/null || true
    return
  fi
  local flat="${key#.}"
  printf '%s' "$json" | tr -d '\n' | sed -n "s/.*\"${flat}\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p" | head -n1
}

cf_api() {
  local method="$1" path="$2" ctype="${3:-application/json}" data_file="${4:-}" allow_404="${5:-0}"
  local resp_file="$TMPDIR_WORK/resp.json"
  local attempt http_code curl_rc=0

  for attempt in 1 2 3; do
    curl_rc=0
    if [ -n "$data_file" ]; then
      http_code="$(curl -sS --max-time 30 -o "$resp_file" -w '%{http_code}' \
        -X "$method" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: ${ctype}" \
        --data-binary "@${data_file}" \
        "${BASE_URL}${path}")" || curl_rc=$?
    else
      http_code="$(curl -sS --max-time 30 -o "$resp_file" -w '%{http_code}' \
        -X "$method" \
        -H "Authorization: Bearer ${API_TOKEN}" \
        -H "Content-Type: ${ctype}" \
        "${BASE_URL}${path}")" || curl_rc=$?
    fi

    if [ "$curl_rc" -eq 0 ]; then
      if [ "$allow_404" -eq 1 ] && [ "$http_code" = "404" ]; then
        CF_STATUS="404"
        CF_BODY=""
        return 0
      fi
      if [[ "$http_code" =~ ^2[0-9][0-9]$ ]]; then
        CF_STATUS="$http_code"
        CF_BODY="$(cat "$resp_file")"
        return 0
      fi
      if [[ "$http_code" =~ ^(429|500|502|503|504)$ ]] && [ "$attempt" -lt 3 ]; then
        sleep "$attempt"
        continue
      fi
      CF_STATUS="$http_code"
      CF_BODY="$(cat "$resp_file" 2>/dev/null || true)"
      local hint=""
      if [ "$http_code" = "401" ] || [ "$http_code" = "403" ]; then
        hint=$'\n请确认 API Token 具备以下 4 项最小权限：\n  - Zone -> Zone -> Read\n  - Zone -> DNS -> Edit\n  - Zone -> Workers Routes -> Edit\n  - Account -> Workers Scripts -> Edit'
      fi
      die "API 请求失败 [${http_code} ${method} ${path}]: ${CF_BODY}${hint}"
    fi

    if [ "$attempt" -lt 3 ]; then
      sleep "$attempt"
      continue
    fi
    die "网络请求失败 [${method} ${path}] (curl exit ${curl_rc})"
  done
}

find_dns_record_id() {
  local json="$1" match_content="${2:-}"
  if [ "$HAS_JQ" -eq 1 ]; then
    if [ -n "$match_content" ]; then
      printf '%s' "$json" | jq -r --arg c "$match_content" '.result[]? | select(.content == $c) | .id' | head -n1
    else
      printf '%s' "$json" | jq -r '.result[0].id // empty'
    fi
    return
  fi
  # Split objects on "},{" safely for Cloudflare DNS list response.
  if [ -n "$match_content" ]; then
    printf '%s' "$json" | tr -d '\n' | sed 's/},{/\n/g' | grep "\"content\":\"${match_content}\"" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -n1 || true
  else
    printf '%s' "$json" | tr -d '\n' | sed -n 's/.*"result":\[{"id":"\([^"]*\)".*/\1/p' | head -n1 || true
  fi
}

find_route_id() {
  local json="$1" pattern="$2"
  if [ "$HAS_JQ" -eq 1 ]; then
    printf '%s' "$json" | jq -r --arg p "$pattern" '.result[]? | select(.pattern == $p) | .id' | head -n1
    return
  fi
  printf '%s' "$json" | tr -d '\n' | sed 's/},{/\n/g' | grep -F "\"pattern\":\"${pattern}\"" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p' | head -n1 || true
}

mask_ipv4_host() {
  local ip_str="$1" token="$2" domain="$3" port="${4:-}"
  local a b c d mask_hex m0 m1 m2 m3 m4 m5 phi plo
  IFS='.' read -r a b c d <<<"$ip_str"
  mask_hex="$(printf 'hm-v1\0%s' "$token" | openssl dgst -sha256 -binary | od -An -tx1 | tr -d ' \n')"
  m0=$(( 16#${mask_hex:0:2} ))
  m1=$(( 16#${mask_hex:2:2} ))
  m2=$(( 16#${mask_hex:4:2} ))
  m3=$(( 16#${mask_hex:6:2} ))
  if [ -n "$port" ]; then
    m4=$(( 16#${mask_hex:8:2} ))
    m5=$(( 16#${mask_hex:10:2} ))
    phi=$(( (port >> 8) & 255 ))
    plo=$(( port & 255 ))
    printf '%02x%02x%02x%02x%02x%02x.%s' "$((a ^ m0))" "$((b ^ m1))" "$((c ^ m2))" "$((d ^ m3))" "$((phi ^ m4))" "$((plo ^ m5))" "$domain"
  else
    printf '%02x%02x%02x%02x.%s' "$((a ^ m0))" "$((b ^ m1))" "$((c ^ m2))" "$((d ^ m3))" "$domain"
  fi
}

make_edge_sig() {
  local token="$1" method="$2" hostname="$3" path="$4"
  local bucket bucket_hex nonce_hex prefix_file msg_file mac_file
  bucket=$(( $(date +%s) / 30 ))
  printf -v bucket_hex '%08x' "$bucket"
  nonce_hex="$(rand_hex 12)"
  prefix_file="$TMPDIR_WORK/sig_prefix.bin"
  msg_file="$TMPDIR_WORK/sig_msg.bin"
  mac_file="$TMPDIR_WORK/sig_mac.bin"
  # Write raw 16-byte prefix (4B bucket BE + 12B nonce).
  printf "$(printf '%s%s' "$bucket_hex" "$nonce_hex" | sed 's/../\\x&/g')" >"$prefix_file"
  {
    printf 'edge-gw-v1\0%s\0%s\0%s\0' "$(printf '%s' "$method" | tr '[:lower:]' '[:upper:]')" "$(printf '%s' "$hostname" | tr '[:upper:]' '[:lower:]')" "$path"
    cat "$prefix_file"
  } >"$msg_file"
  openssl dgst -sha256 -mac HMAC -macopt "key:${token}" -binary "$msg_file" >"$mac_file"
  cat "$prefix_file" "$mac_file" | openssl base64 -A | tr -d '=' | tr '+/' '-_'
}

verify_live_worker() {
  local base_domain="$1" path="$2"
  local probe_host url status body i
  probe_host="$(rand_hex 4).${base_domain}"
  url="https://${probe_host}${path}"
  printf '\n开始探测线上 Worker（等待边缘传播）: %s\n' "$url"

  for i in 1 2 3 4; do
    body=""
    status="$(curl -sS --max-time 15 -o "$TMPDIR_WORK/probe_body" -w '%{http_code}' -H "User-Agent: Mozilla/5.0" "$url" 2>/dev/null || echo "000")"
    body="$(head -c 120 "$TMPDIR_WORK/probe_body" 2>/dev/null || true)"
    if [ "$status" = "404" ] && [ "$body" = "Not Found" ]; then
      printf '[✓] 无认证探测返回统一静默 404 Not Found\n'
      break
    fi
    [ "$i" -lt 4 ] && sleep 3
  done
  if [ "$status" != "404" ] || [ "$body" != "Not Found" ]; then
    printf '[!] 无认证探测异常: status=%s body=%q（可能仍在传播中，稍后重试）\n' "$status" "$body"
  fi

  if [ -n "$TEST_IP" ]; then
    local test_host="$TEST_IP" test_port="" signed_host sig st2 b2
    if [[ "$TEST_IP" == *:* ]]; then
      test_host="${TEST_IP%%:*}"
      test_port="${TEST_IP##*:}"
    fi
    if [ "$HOST_FORMAT" = "dashed" ]; then
      if [ -n "$test_port" ]; then
        signed_host="${test_host//./-}-${test_port}.${base_domain}"
      else
        signed_host="${test_host//./-}.${base_domain}"
      fi
    else
      signed_host="$(mask_ipv4_host "$test_host" "$AUTH_TOKEN" "$base_domain" "$test_port")"
    fi
    sig="$(make_edge_sig "$AUTH_TOKEN" "GET" "$signed_host" "$path")"
    st2="$(curl -sS --max-time 15 -o "$TMPDIR_WORK/probe_signed" -w '%{http_code}' \
      -H "User-Agent: Mozilla/5.0" -H "${AUTH_HEADER}: ${sig}" \
      "https://${signed_host}${path}" 2>/dev/null || echo "000")"
    b2="$(head -c 120 "$TMPDIR_WORK/probe_signed" 2>/dev/null || true)"
    printf '[i] 已签名测试 (%s -> %s): status=%s body=%q\n' "$TEST_IP" "$signed_host" "$st2" "$b2"
  fi
}

# Parse CLI args
while [ $# -gt 0 ]; do
  case "$1" in
    --token) API_TOKEN="${2:?missing value for --token}"; shift 2 ;;
    --account-id) ACCOUNT_ID="${2:?missing value for --account-id}"; shift 2 ;;
    --domain) DOMAIN="${2:?missing value for --domain}"; shift 2 ;;
    --auth-token) AUTH_TOKEN="${2:?missing value for --auth-token}"; shift 2 ;;
    --auth-header) AUTH_HEADER="${2:?missing value for --auth-header}"; shift 2 ;;
    --random-header) RANDOM_HEADER=1; shift ;;
    --host-format) HOST_FORMAT="${2:?missing value for --host-format}"; shift 2 ;;
    --worker-name) WORKER_NAME="${2:?missing value for --worker-name}"; shift 2 ;;
    --prefix) SUBDOMAIN_PREFIX="${2:?missing value for --prefix}"; shift 2 ;;
    --origin-protocol) ORIGIN_PROTOCOL="${2:?missing value for --origin-protocol}"; shift 2 ;;
    --origin-port) ORIGIN_PORT="${2:?missing value for --origin-port}"; shift 2 ;;
    --origin-dns-suffix) ORIGIN_DNS_SUFFIX="${2:?missing value for --origin-dns-suffix}"; shift 2 ;;
    --allowed-path) ALLOWED_PATH="${2:?missing value for --allowed-path}"; shift 2 ;;
    --random-path) RANDOM_PATH=1; shift ;;
    --allowed-ips) ALLOWED_IPS="${2:?missing value for --allowed-ips}"; shift 2 ;;
    --allowed-ports) ALLOWED_PORTS="${2:?missing value for --allowed-ports}"; shift 2 ;;
    --preferred-ips) PREFERRED_IPS="${2:?missing value for --preferred-ips}"; shift 2 ;;
    --save-yaml) SAVE_YAML="${2:?missing value for --save-yaml}"; shift 2 ;;
    --verify) DO_VERIFY=1; shift ;;
    --test-ip) TEST_IP="${2:?missing value for --test-ip}"; shift 2 ;;
    --uninstall) DO_UNINSTALL=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数: $1（使用 --help 查看帮助）" ;;
  esac
done

WORKER_CODE="$(build_worker_code)"
if [ "$DRY_RUN" -eq 1 ]; then
  printf '%s\n' "$WORKER_CODE"
  exit 0
fi

need_cmd curl
need_cmd openssl
need_cmd sed
need_cmd tr

DOMAIN="$(normalize_domain "$DOMAIN")"
if [ -t 0 ]; then
  if [ -z "$API_TOKEN" ]; then
    read -rsp "Cloudflare API Token: " API_TOKEN
    printf '\n'
  fi
  if [ -z "$DOMAIN" ]; then
    read -rp "Cloudflare 主域名 (例如 example.com): " DOMAIN
    DOMAIN="$(normalize_domain "$DOMAIN")"
  fi
fi

[ -n "$API_TOKEN" ] && [ -n "$DOMAIN" ] || die "请提供 --token 和 --domain（或设置 CF_API_TOKEN / CF_DOMAIN）。"
SUBDOMAIN_PREFIX="$(printf '%s' "$SUBDOMAIN_PREFIX" | sed 's/^[[:space:]]*//;s/\.*$//')"

TMPDIR_WORK="$(mktemp -d)"

# 1. Verify token
cf_api GET "/user/tokens/verify"
token_status="$(json_get_str "$CF_BODY" '.result.status')"
[ "$token_status" = "active" ] || die "API Token 状态异常: ${token_status}"
printf '[✓] API Token 验证通过\n'

# 2. Fetch Zone ID & auto-discover Account ID
cf_api GET "/zones?name=${DOMAIN}"
ZONE_ID="$(find_dns_record_id "$CF_BODY")"
[ -n "$ZONE_ID" ] || die "未找到域名 ${DOMAIN}，请确认已托管到当前 Cloudflare 账户。"
if [ -z "$ACCOUNT_ID" ]; then
  if [ "$HAS_JQ" -eq 1 ]; then
    ACCOUNT_ID="$(printf '%s' "$CF_BODY" | jq -r '.result[0].account.id // empty')"
  else
    ACCOUNT_ID="$(printf '%s' "$CF_BODY" | tr -d '\n' | sed -n 's/.*"account":{[^}]*"id":"\([^"]*\)".*/\1/p' | head -n1)"
  fi
fi
[ -n "$ACCOUNT_ID" ] || die "未能自动获取 Account ID，请通过 --account-id 手动指定。"
printf '[✓] 获取到 Zone ID: %s / Account ID: %s\n' "$ZONE_ID" "$ACCOUNT_ID"

FULL_NAME="${SUBDOMAIN_PREFIX}.${DOMAIN}"
ROUTE_PATTERN="${FULL_NAME}/*"

# Uninstall mode
if [ "$DO_UNINSTALL" -eq 1 ]; then
  cf_api GET "/zones/${ZONE_ID}/workers/routes"
  RID="$(find_route_id "$CF_BODY" "$ROUTE_PATTERN")"
  if [ -n "$RID" ]; then
    cf_api DELETE "/zones/${ZONE_ID}/workers/routes/${RID}" "application/json" "" 1
    printf '[✓] 已删除 Worker 路由: %s\n' "$ROUTE_PATTERN"
  fi
  cf_api GET "/zones/${ZONE_ID}/dns_records?type=A&name=${FULL_NAME}"
  DID="$(find_dns_record_id "$CF_BODY" "192.0.2.1")"
  if [ -n "$DID" ]; then
    cf_api DELETE "/zones/${ZONE_ID}/dns_records/${DID}" "application/json" "" 1
    printf '[✓] 已删除泛域名占位记录: %s\n' "$FULL_NAME"
  fi
  cf_api DELETE "/accounts/${ACCOUNT_ID}/workers/scripts/${WORKER_NAME}" "application/json" "" 1
  printf '[✓] 已删除 Worker 脚本: %s\n' "$WORKER_NAME"
  printf '\n清理完成！\n'
  exit 0
fi

# Generate auth token / random header / random path if requested
[ -n "$AUTH_TOKEN" ] || AUTH_TOKEN="$(rand_b64url 32)"
if [ "$RANDOM_HEADER" -eq 1 ]; then
  AUTH_HEADER="$(generate_random_header)"
fi
[[ "$AUTH_HEADER" =~ $HEADER_NAME_RE ]] || die "无效的 --auth-header: ${AUTH_HEADER}（仅允许 [A-Za-z0-9_-]）"

if [ "$RANDOM_PATH" -eq 1 ]; then
  ALLOWED_PATH="$(generate_random_path)"
elif [ -n "$ALLOWED_PATH" ] && [[ "$ALLOWED_PATH" != /* ]]; then
  ALLOWED_PATH="/${ALLOWED_PATH}"
fi
url_encode() {
  local s="$1" out="" i ch hex
  LC_ALL=C
  for ((i = 0; i < ${#s}; i++)); do
    ch="${s:i:1}"
    case "$ch" in
      [a-zA-Z0-9.~_-]) out+="$ch" ;;
      *)
        printf -v hex '%%%02X' "'$ch"
        out+="$hex"
        ;;
    esac
  done
  printf '%s' "$out"
}

build_cf_override_url() {
  local domain="$1" token="$2" header="$3" fmt="$4" path="$5" prefs="$6"
  local enc_tok qs="" sep=""
  enc_tok="$(url_encode "$token")"
  if [ -n "$header" ] && [ "$header" != "X-Client-Signature" ]; then
    qs+="${sep}hdr=$(url_encode "$header")"; sep="&"
  fi
  if [ -n "$fmt" ] && [ "$fmt" != "masked" ]; then
    qs+="${sep}fmt=$(url_encode "$fmt")"; sep="&"
  fi
  if [ -n "$path" ] && [ "$path" != "/api/v2/stream" ]; then
    qs+="${sep}path=$(url_encode "$path")"; sep="&"
  fi
  if [ -n "$prefs" ]; then
    qs+="${sep}ips=$(url_encode "$prefs")"; sep="&"
  fi
  if [ -n "$qs" ]; then
    printf 'kot-cf://%s@%s?%s' "$enc_tok" "$domain" "$qs"
  else
    printf 'kot-cf://%s@%s' "$enc_tok" "$domain"
  fi
}

ALLOWED_IPS="$(printf '%s' "$ALLOWED_IPS" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | paste -sd ',' - || true)"
ALLOWED_PORTS="$(printf '%s' "$ALLOWED_PORTS" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | paste -sd ',' - || true)"
PREFERRED_IPS="$(printf '%s' "$PREFERRED_IPS" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | grep -v '^$' | paste -sd ',' - || true)"

printf '开始部署 (%s, worker=%s, host_format=%s)...\n' "$FULL_NAME" "$WORKER_NAME" "$HOST_FORMAT"

# 3. Ensure wildcard A record -> 192.0.2.1 (proxied: true)
dns_payload="$TMPDIR_WORK/dns.json"
printf '{"type":"A","name":"%s","content":"192.0.2.1","proxied":true,"ttl":1}' "$(json_escape "$SUBDOMAIN_PREFIX")" >"$dns_payload"
cf_api GET "/zones/${ZONE_ID}/dns_records?type=A&name=${FULL_NAME}"
EXISTING_DNS_ID="$(find_dns_record_id "$CF_BODY")"
if [ -n "$EXISTING_DNS_ID" ]; then
  cf_api PUT "/zones/${ZONE_ID}/dns_records/${EXISTING_DNS_ID}" "application/json" "$dns_payload"
  printf '[✓] 已更新泛域名解析: %s -> 192.0.2.1 (Proxied)\n' "$FULL_NAME"
else
  cf_api POST "/zones/${ZONE_ID}/dns_records" "application/json" "$dns_payload"
  printf '[✓] 已创建泛域名解析: %s -> 192.0.2.1 (Proxied)\n' "$FULL_NAME"
fi

# 4. Upload ES Module Worker with secret_text binding
bindings="{\"type\":\"secret_text\",\"name\":\"AUTH_TOKEN\",\"text\":\"$(json_escape "$AUTH_TOKEN")\"}"
bindings="${bindings},{\"type\":\"plain_text\",\"name\":\"AUTH_HEADER\",\"text\":\"$(json_escape "$AUTH_HEADER")\"}"
if [ -n "$ALLOWED_PATH" ]; then
  bindings="${bindings},{\"type\":\"plain_text\",\"name\":\"ALLOWED_PATH\",\"text\":\"$(json_escape "$ALLOWED_PATH")\"}"
fi
if [ -n "$ALLOWED_IPS" ]; then
  bindings="${bindings},{\"type\":\"plain_text\",\"name\":\"ALLOWED_IPS\",\"text\":\"$(json_escape "$ALLOWED_IPS")\"}"
fi
if [ -n "$ALLOWED_PORTS" ]; then
  bindings="${bindings},{\"type\":\"plain_text\",\"name\":\"ALLOWED_PORTS\",\"text\":\"$(json_escape "$ALLOWED_PORTS")\"}"
fi
metadata="{\"main_module\":\"worker.js\",\"compatibility_date\":\"2026-01-01\",\"bindings\":[${bindings}]}"

boundary="----CFBoundary$(rand_hex 16)"
multipart_file="$TMPDIR_WORK/worker.multipart"
{
  printf -- '--%s\r\n' "$boundary"
  printf 'Content-Disposition: form-data; name="metadata"\r\n'
  printf 'Content-Type: application/json\r\n\r\n'
  printf '%s\r\n' "$metadata"
  printf -- '--%s\r\n' "$boundary"
  printf 'Content-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
  printf 'Content-Type: application/javascript+module\r\n\r\n'
  printf '%s\r\n' "$WORKER_CODE"
  printf -- '--%s--\r\n' "$boundary"
} >"$multipart_file"

cf_api PUT "/accounts/${ACCOUNT_ID}/workers/scripts/${WORKER_NAME}" "multipart/form-data; boundary=${boundary}" "$multipart_file"
printf '[✓] 已上传并部署 Worker: %s（AUTH_TOKEN 已作为 Secret 绑定）\n' "$WORKER_NAME"

# 5. Bind wildcard route
route_payload="$TMPDIR_WORK/route.json"
printf '{"pattern":"%s","script":"%s"}' "$(json_escape "$ROUTE_PATTERN")" "$(json_escape "$WORKER_NAME")" >"$route_payload"
cf_api GET "/zones/${ZONE_ID}/workers/routes"
EXISTING_ROUTE_ID="$(find_route_id "$CF_BODY" "$ROUTE_PATTERN")"
if [ -n "$EXISTING_ROUTE_ID" ]; then
  cf_api PUT "/zones/${ZONE_ID}/workers/routes/${EXISTING_ROUTE_ID}" "application/json" "$route_payload"
  printf '[✓] 已更新 Worker 路由: %s -> %s\n' "$ROUTE_PATTERN" "$WORKER_NAME"
else
  cf_api POST "/zones/${ZONE_ID}/workers/routes" "application/json" "$route_payload"
  printf '[✓] 已绑定 Worker 路由: %s -> %s\n' "$ROUTE_PATTERN" "$WORKER_NAME"
fi

if [ "$SUBDOMAIN_PREFIX" = "*" ]; then
  CF_DOMAIN="$DOMAIN"
else
  CF_DOMAIN="$(normalize_domain "${SUBDOMAIN_PREFIX}.${DOMAIN}")"
fi
EFF_PATH="${ALLOWED_PATH:-/api/v2/stream}"
CF_OVERRIDE_URL="$(build_cf_override_url "$CF_DOMAIN" "$AUTH_TOKEN" "$AUTH_HEADER" "$HOST_FORMAT" "$EFF_PATH" "$PREFERRED_IPS")"
PREF_YAML_LINE="    # preferred_ips: [\"saas.sin.fan\"]"
if [ -n "$PREFERRED_IPS" ]; then
  pref_items=""
  IFS=',' read -ra _pref_arr <<<"$PREFERRED_IPS"
  for _p in "${_pref_arr[@]}"; do
    [ -n "$_p" ] || continue
    [ -n "$pref_items" ] && pref_items+=", "
    pref_items+="\"$(json_escape "$_p")\""
  done
  [ -n "$pref_items" ] && PREF_YAML_LINE="    preferred_ips: [${pref_items}]"
fi

SNIPPET="$(cat <<YAML
xhttp:
  path: "${EFF_PATH}"
  plain_http: false
  insecure_skip_verify: true
  cf_dynamic:
    enabled: true
    domain: "${CF_DOMAIN}"
    auth_token: "${AUTH_TOKEN}"
    auth_header: "${AUTH_HEADER}"
    host_format: "${HOST_FORMAT}"
${PREF_YAML_LINE}
    # auto_select_ip: true
YAML
)"

if [ -n "$SAVE_YAML" ]; then
  (umask 077 && printf '%s\n' "$SNIPPET" >"$SAVE_YAML")
  chmod 600 "$SAVE_YAML"
  printf '[✓] 已保存客户端配置片段: %s (chmod 600)\n' "$SAVE_YAML"
fi

if [ "$DO_VERIFY" -eq 1 ]; then
  verify_live_worker "$CF_DOMAIN" "$EFF_PATH"
fi

printf '\n全部配置完成！请妥善保存下方 auth_token，并可在不再需要更新时删除 Cloudflare API Token。\n'
[ -n "$ALLOWED_PATH" ] && printf '路径限制: ALLOWED_PATH=%s\n' "$ALLOWED_PATH"
[ -n "$ALLOWED_IPS" ] && printf '源站白名单: ALLOWED_IPS=%s\n' "$ALLOWED_IPS"
[ -n "$ALLOWED_PORTS" ] && printf '端口白名单: ALLOWED_PORTS=%s\n' "$ALLOWED_PORTS"
printf '\n快速覆盖配置 URL（kot-cf://）：\n  %s\n' "$CF_OVERRIDE_URL"
printf '\n客户端一键导入命令：\n  kot cf-import -c /etc/kot/client.yaml '\''%s'\''\n' "$CF_OVERRIDE_URL"
printf '  # 或直接叠加到 kot:// 启动：\n  kot run --cf '\''%s'\'' '\''<kot://...>'\''\n' "$CF_OVERRIDE_URL"
printf '\n客户端配置（单域名）：\n%s\n' "$SNIPPET"
cat <<YAML

多域名容灾池条目（追加到 xhttp.cf_dynamic.domains）：
      - domain: "${CF_DOMAIN}"
        auth_token: "${AUTH_TOKEN}"
        auth_header: "${AUTH_HEADER}"
        host_format: "${HOST_FORMAT}"
YAML
