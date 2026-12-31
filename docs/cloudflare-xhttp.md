# Cloudflare Wildcard Dynamic Routing (Tier-3 XHTTP)

**English** | [简体中文](cloudflare-xhttp.zh-CN.md) | [← Back to README](../README.md)

---

`kot v3.0.0` supports optional Cloudflare wildcard Worker routing (`xhttp.cf_dynamic`) for **Tier-3 XHTTP**. When enabled, traffic bypasses blocked or lossy direct IPs via Cloudflare's edge using:

- **Automatic 3-tier fallback**: `Tier-1 Fake-TCP → Tier-2 UDP/H3-Masq → Tier-3 XHTTP (CF)`. Non-CF ports (e.g. `:40443`) automatically map to `:443` (HTTPS) or `:80` (HTTP), and the cold-start handshake timeout floors at `10s`.
- **`packet-up` transport**: `GET ?s=<id>&m=p` streaming downlink + pipelined `Content-Length` `POST ?s=<id>&seq=<n>` uplink (4 concurrent HTTP/2 streams, up to 2 idempotent retries per chunk), avoiding Cloudflare streaming-`POST` buffering timeouts.
- **Anti-fingerprint & anti-abuse**: neutral Worker name (`edge-gateway`), keyed 8-hex masked subdomains (`host_format: "masked"`), compact 64-char base64url HMAC-SHA256 edge header (default `X-Client-Signature`, customizable), inner `X-Request-Token` header, Worker `secret_text` binding, private-IP & redirect (`redirect: "manual"`) protection, and uniform `404 Not Found` on all rejected requests.
- **Preferred edge IPs (`preferred_ips`)**: direct TCP+TLS handshake racing across resolved IPs (IPv4-first) with exact-IP pinning and 5-minute sticky caching (bypasses ambient `HTTP(S)_PROXY` env vars; auto-evicts on dial/TLS/`5xx` errors).
- **Multi-domain quota failover (`domains`)**: fails over across multiple Cloudflare accounts when hitting the free-tier daily Worker limit (`429`, 30-minute cooldown; other errors 2-minute cooldown).

---

## Step 1: Prepare Cloudflare Parameters

1. **Domain**: Managed on Cloudflare (e.g. `xx.com`).
2. **Account ID**: Dashboard right sidebar or **Workers & Pages** overview.
3. **API Token** (4 minimum permissions; safe to delete after deployment):
   - `Zone → Zone → Read`
   - `Zone → DNS → Edit`
   - `Zone → Workers Routes → Edit`
   - `Account → Workers Scripts → Edit`

---

## Step 2: Deploy the Worker

Use the zero-Python Bash script [scripts/cf-worker-deploy.sh](../scripts/cf-worker-deploy.sh) (only `bash`, `curl`, `openssl`; optional `jq`), or the Python 3 alternative [scripts/cf-worker-deploy.py](../scripts/cf-worker-deploy.py). Both are idempotent and auto-discover Zone ID and Account ID from `--domain`:

```bash
bash scripts/cf-worker-deploy.sh \
  --token "<CLOUDFLARE_API_TOKEN>" \
  --domain "xx.com" \
  --random-path --random-header \
  --origin-protocol "https:" \
  --origin-port "8443" \
  --verify
```

Common flags (also via `CF_*` env vars):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--auth-token` | auto-generated | Shared HMAC secret stored as Worker `secret_text` binding |
| `--auth-header` | `X-Client-Signature` | Custom auth request header name |
| `--host-format` | `masked` | `masked` (keyed 8-hex) or `dashed` (`a-b-c-d`) |
| `--worker-name` | `edge-gateway` | Worker script name |
| `--prefix` | `*` | Wildcard DNS/route prefix (free Universal SSL covers `*.xx.com`) |
| `--origin-dns-suffix` | `nip.io` | Origin DNS suffix to bypass Cloudflare Workers Error 1003 (`""` uses raw IP) |
| `--origin-port` | `8443` | Override origin port (default `8443` HTTPS; clients leave unset) |
| `--allowed-path` | `/api/v2/stream` | Restrict forwarded URL path (`""` disables) |
| `--allowed-ips` | empty | Optional comma-separated IPv4 origin allowlist |
| `--dry-run` | — | Print generated Worker JS without calling Cloudflare API |

---

## Step 3: Configure `kot`

### Client YAML (Full Example)

Use `domain` + `auth_token` for a single domain, or `domains` for multi-account quota failover (**note: `auth_token` is the Worker auth secret printed by the deploy script, NOT your Cloudflare API Token**):

```yaml
mode: client
psk: "your-strong-random-psk"
server_addr: "203.0.113.10:443"     # non-CF ports (e.g. :40443) auto-map to :443

transport: auto                     # or "xhttp"

xhttp:
  path: "/assets/sync"              # match Worker --allowed-path
  plain_http: false
  insecure_skip_verify: true
  cf_dynamic:
    enabled: true
    auth_header: "X-App-Signature"  # match Worker --auth-header
    host_format: "masked"           # "masked" (default) or "dashed"
    preferred_ips: ["saas.sin.fan"] # optional CF preferred edge IPs/domains
    auto_select_ip: true            # TCP+TLS race with exact-IP pinning & 5m cache
    domains:
      - domain: "acct1.com"
        auth_token: "<WORKER_SECRET_FOR_ACCT1>"
      - domain: "acct2.com"
        auth_token: "<WORKER_SECRET_FOR_ACCT2>"
        auth_header: "X-Other-Sig"  # optional per-domain override
```

If multiple Workers were deployed with the same `--auth-token`, you can place `auth_token` at the `cf_dynamic` level and list bare domain strings in `domains` (e.g. `["acct1.com", "acct2.com"]`).

Run `kill -HUP $(pidof kot)` to hot-reload config changes.

### Server YAML (Recommended default: `https:` `:8443` + auth)

```yaml
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:443"
listen_ports: [8443, 2087, 2083, 2096]
share_port: true
transports: ["auto"]
xhttp:
  listen: ""                        # auto-selects :8443 (TLS + PSK/HMAC auth)
  path: "/assets/sync"
  plain_http: false
```

---

## Notes

- **Supported CF proxy & origin ports**:
  - HTTPS: `443`, `2053`, `2083`, `2087`, `2096`, `8443`
  - HTTP: `80`, `8080`, `8880`, `2052`, `2082`, `2086`, `2095`
  - **Important**: Cloudflare Workers **cannot** connect back to arbitrary non-CF origin ports (such as `:40443`). `kot init` therefore defaults to **`443, 8443, 2087, 2083, 2096`** (all CF HTTPS-compatible).
- **Coexistence with existing web services (Caddy / Nginx / Go HTTPS) & port reuse**:
  - **`:443` (Fake-TCP + UDP)**: with `share_port: true`, both `Fake-TCP` (`nfqueue 4430`) and `udp-h3masq` (`nfqueue 4431`) coexist with an existing `:443` web server — authenticated `kot` flows enter `kot`, while normal traffic passes back to the original `:443` listener.
  - **`xhttp` defaults to `:8443` (HTTPS + auth)**: when `xhttp.listen` is omitted, `xhttp` prefers **`:8443`** whenever it is listed and free (TLS + `kot` PSK/HMAC auth instead of plaintext `8080`). Clients omit `origin_port` so the Worker automatically targets `https:<ip>.nip.io:8443` (use Cloudflare SSL/TLS mode **Full** — not Full (strict) — with ephemeral self-signed certs).
  - **SSL fallback**: bare `host:port` values in `tls.fallback_addr` default to **HTTPS/SSL with certificate verification skipped** (`InsecureSkipVerify: true`) so self-signed or loopback certificates work seamlessly.
- **Error 1003 & IPv4**: Cloudflare Workers `fetch()` rejects bare IP literals with `403 error code: 1003`; the deploy script defaults to `--origin-dns-suffix nip.io` (or `sslip.io`) to avoid it. Only IPv4 origin addresses are supported.
- **Preferred IPs**: Prefer verified low-loss edges (e.g. from `CloudflareST`) rather than mixing unverified public domains, because a fast TLS handshake alone does not guarantee sustained bulk throughput.
- **DNS & Clock**: Specific DNS records take precedence over `*`; keep client clocks within `±30s`.
