# Cloudflare Wildcard Dynamic Routing (Tier-3 XHTTP)

**English** | [简体中文](cloudflare-xhttp.zh-CN.md) | [← Back to README](../README.md)

---

`kot v3.0.0` provides an opt-in **Cloudflare wildcard dynamic routing** switch (`xhttp.cf_dynamic`) for **Tier-3 XHTTP**. When enabled, the client encodes the target IPv4 address into an opaque keyed 8-hex subdomain label (`host_format: "masked"` by default, e.g., `a3f912c4.xx.com`), signs every request with a **compact 64-char base64url HMAC-SHA256 header** (neutral default `X-Client-Signature`, customizable via `auth_header`), and routes through Cloudflare's edge and an authenticated Worker.

```text
kot client (xhttp.cf_dynamic.enabled: true)
   │  HTTPS: https://a3f912c4.xx.com:443/assets/sync?s=...
   │  Header: X-Client-Signature: <64-char base64url opaque token>
   │  Header: X-Request-Token: <inner auth token>
   ▼
Cloudflare Edge (Anycast + Universal SSL *.xx.com)
   │  Workers Route: *.xx.com/*
   ▼
Cloudflare Worker (edge-gateway, uniform 404 Not Found on all failures)
   │  unmask IPv4 → block private/allowlist → strip header → fetch(1-2-3-4.nip.io, redirect: "manual")
   ▼
kot server (Tier-3 XHTTP + stateful replay cache + X25519/PSK AEAD)
```

---

## Anti-Abuse & Anti-Fingerprint Layers

1. **Zero Product Signatures**:
   - Neutral default Worker name (`edge-gateway`), zero product-specific strings/comments/hints in deployed Worker JS.
   - Inner XHTTP auth header switched to neutral `X-Request-Token` (server still accepts legacy `X-Kot-Auth` for compatibility; client only emits `X-Request-Token`).
   - Edge Worker auth header defaults to neutral `X-Client-Signature` and is customizable per deployment via `auth_header` / `--auth-header`.
2. **Compact Opaque Base64url Token (No Dotted Pattern)**:
   - `auth_token` is isolated from tunnel `psk` and stored as a Cloudflare Worker **`secret_text` binding**.
   - Wire format: `base64url_nopad([4B uint32 bucket BE][12B nonce][32B HMAC-SHA256])` (64 URL-safe chars, `±1` 30s bucket tolerance).
   - Signed message: `"edge-gw-v1\0" + METHOD + "\0" + hostname + "\0" + pathname + "\0" + bucketBE(4B) + nonce(12B)`.
   - Verified in constant time via Web Crypto `crypto.subtle.verify`; auth header is stripped before forwarding upstream.
3. **Keyed Opaque Subdomain (`host_format: "masked"` default)**:
   - XORs the 4 IPv4 bytes with `SHA-256("hm-v1\0" + auth_token)[:4]` and renders 8 lowercase hex chars (`a3f912c4.xx.com`).
   - Different users get completely different subdomains for the same origin IP. Set `host_format: "dashed"` (`--host-format dashed`) for legacy `1-2-3-4.xx.com` compatibility.
4. **Uniform Silent `404 Not Found`**:
   - Missing secret, wrong method/path, invalid/expired token, malformed label, private/reserved IP, and non-allowlisted IPs all return the identical `404 Not Found` response.
5. **Optional Allowlists & SSRF Protection**:
   - `ALLOWED_PATH` (default `/api/v2/stream`; customize to reduce shared path patterns), optional `ALLOWED_IPS`, private/CGNAT/link-local/multicast blocking, and `redirect: "manual"`.

---

## Step 1: Prepare 3 Cloudflare Parameters

1. **Domain**: A root domain managed on Cloudflare, e.g., `xx.com`.
2. **Account ID**: Dashboard home right sidebar or **Workers & Pages** overview.
3. **API Token** (4 minimum permissions):
   - `Zone` → `Zone` → `Read`
   - `Zone` → `DNS` → `Edit`
   - `Zone` → `Workers Routes` → `Edit`
   - `Account` → `Workers Scripts` → `Edit`

---

## Step 2: Deploy the Worker

Use the zero-dependency Python 3 script [scripts/cf-worker-deploy.py](../scripts/cf-worker-deploy.py):

```bash
python3 scripts/cf-worker-deploy.py \
  --token "<CLOUDFLARE_API_TOKEN>" \
  --account-id "<CLOUDFLARE_ACCOUNT_ID>" \
  --domain "xx.com" \
  --auth-header "X-App-Signature" \
  --allowed-path "/assets/sync" \
  --origin-protocol "http:" \
  --origin-port "8080"
```

Key flags (env vars: `CF_AUTH_TOKEN`, `CF_AUTH_HEADER`, `CF_HOST_FORMAT`, `CF_WORKER_NAME`, `CF_ORIGIN_PROTOCOL`, `CF_ORIGIN_PORT`, `CF_ORIGIN_DNS_SUFFIX`, `CF_ALLOWED_PATH`, `CF_ALLOWED_IPS`):

- `--auth-header`: custom auth header name (default `X-Client-Signature`).
- `--host-format masked|dashed`: default `masked` (opaque 8-hex); `dashed` uses `a-b-c-d`.
- `--origin-dns-suffix`: origin DNS suffix (default `nip.io`, or `sslip.io`) to avoid Cloudflare Workers **Error 1003** on bare IP `fetch()`. Pass `""` for raw IP.
- `--allowed-path`: restrict forwarded path (default `/api/v2/stream`; `""` disables).
- `--allowed-ips`: optional comma-separated IPv4 allowlist.
- `--dry-run`: preview generated Worker JS without calling Cloudflare API.

---

## Step 3: Configure `kot`

```yaml
mode: client
psk: "your-strong-random-psk"
server_addr: "203.0.113.10:443"

transport: auto                   # or "xhttp"

xhttp:
  path: "/assets/sync"
  plain_http: false
  insecure_skip_verify: true
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "<AUTH_TOKEN printed by deploy script>"
    auth_header: "X-App-Signature"
    host_format: "masked"
```

Server (when Worker uses `--origin-protocol "http:"`):

```yaml
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:8080"
transports: ["xhttp"]
xhttp:
  listen: "0.0.0.0:8080"
  path: "/assets/sync"
  plain_http: true
```

## Step 4: Optimize with Cloudflare Preferred Edge IPs

When `cf_dynamic` is enabled, `kot` automatically uses **`packet-up` mode** (`GET ?s=<id>&m=p` streaming downlink + pipelined `Content-Length` `POST ?s=<id>&seq=<n>` uplink) so Cloudflare never stalls waiting for a streaming `POST` EOF.

To bypass congested default Anycast routes, specify one or more Cloudflare preferred edge IPs or domains in `preferred_ips`. `kot` dials the TCP+TLS socket directly to the preferred edge while keeping TLS SNI, HTTP `Host`, and HMAC signatures set to the masked wildcard hostname:

```yaml
xhttp:
  path: "/assets/sync"
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "<AUTH_TOKEN printed by deploy script>"
    auth_header: "X-App-Signature"
    host_format: "masked"
    preferred_ips:
      - "104.16.132.229"
      - "172.64.155.209"
      - "cf.example.com:443"
    auto_select_ip: true   # default true: parallel TCP+TLS handshake race with 5m sticky cache & auto-eviction
```

Update `preferred_ips` from tools like `CloudflareST` and run `kill -HUP $(pidof kot)` for zero-downtime hot reload.

### Multi-Domain Failover (Avoid Daily Worker Quota Limits)

Cloudflare's free Workers plan limits each account to 100k requests/day (`429 Too Many Requests` when exhausted). Configure multiple wildcard domains across separate Cloudflare accounts under `domains:`:

```yaml
xhttp:
  path: "/assets/sync"
  cf_dynamic:
    enabled: true
    auth_header: "X-App-Signature"
    host_format: "masked"
    preferred_ips: ["saas.sin.fan"]
    domains:
      - domain: "acct1.com"
        auth_token: "<ACCOUNT_1_AUTH_TOKEN>"
      - domain: "acct2.com"
        auth_token: "<ACCOUNT_2_AUTH_TOKEN>"
        auth_header: "X-Other-Sig"   # optional per-domain override
```

- On HTTP **`429`**, the exhausted domain enters a **30-minute cooldown** and `kot` immediately retries on the next healthy domain (both during `GET` dial and active `packet-up` `POST` uploads).
- On `5xx`, `403`, `404`, or network errors, the domain enters a **2-minute cooldown**.
- Bare string shorthand (`domains: ["acct1.com", "acct2.com"]`) inherits top-level `auth_token` / `auth_header` / `host_format` / `preferred_ips`.

---

## Notes & Live-Verified Behavior

- **DNS & Universal SSL**: Specific DNS records take precedence over `*`; free Universal SSL only covers first-level wildcards (`*.xx.com`).
- **Supported CF ports**: HTTPS (`443`, `2053`, `2083`, `2087`, `2096`, `8443`), HTTP (`80`, `8080`, `8880`, `2052`, `2082`, `2086`, `2095`).
- **IPv4, Clock Sync & Error 1003**: IPv4 origins only; keep client clock within `±30s`. Direct `fetch("http://<raw-ip>")` from Cloudflare Workers returns **403 `error code: 1003`** in live testing; `--origin-dns-suffix nip.io` (default) resolves via `1-2-3-4.nip.io` and succeeds cleanly.
