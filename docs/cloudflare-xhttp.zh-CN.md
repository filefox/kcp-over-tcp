# Cloudflare 泛域名动态解析（Tier-3 XHTTP）

[English](cloudflare-xhttp.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

`kot v3.0.0` 在 **Tier-3 XHTTP** 中内置了 Cloudflare 泛域名 Worker 动态回源开关（`xhttp.cf_dynamic`），用于在源站 IP 丢包或被墙时自动经 Cloudflare 边缘回源：

- **三级回落兼容 IP 被墙**：`Tier-1 Fake-TCP → Tier-2 UDP/H3-Masq → Tier-3 XHTTP (CF)`。`server_addr` 使用非 CF 端口（如 `:40443`）时自动映射到 `:443`（HTTPS）或 `:80`（HTTP），握手超时下限自动提升至 `10s`。
- **`packet-up` 分包上行**：`GET ?s=<id>&m=p` 保持长流实时下行 + 带精确 `Content-Length` 的 `POST ?s=<id>&seq=<n>` 并发上行（4 路 HTTP/2 流水线、单包最多 2 次幂等重试），规避 Cloudflare 缓冲流式 `POST` 导致的 `504` 超时。
- **去特征与防滥用**：默认中性 Worker 名 `edge-gateway`、密钥混淆 8 位十六进制子域（`host_format: "masked"`）、紧凑 64 位 `base64url` HMAC-SHA256 边缘认证头（默认 `X-Client-Signature`，支持自定义）、内层 `X-Request-Token` 认证头、Worker `secret_text` 绑定、内网/保留 IP 拦截、`redirect: "manual"`，所有异常与未认证请求统一返回静默 `404 Not Found`。
- **优选 IP / 优选域名（`preferred_ips`）**：并发 **TCP+TLS 握手竞速**（按域名展开独立 IP、IPv4 优先），精确锁定胜出 IP 并缓存 5 分钟（直连优选边缘时自动忽略环境 `HTTP(S)_PROXY` 变量；连接失败/TLS 异常/`5xx` 自动淘汰重选）。
- **多泛域名容灾（`domains`）**：配置多个不同 Cloudflare 账户的泛域名，遇单账户每日 10 万次 Worker 请求上限（`429`）自动冷却 **30 分钟**并立即切换至下一个域名（其他错误冷却 **2 分钟**）。

---

## 第一步：准备 Cloudflare 参数

1. **域名**：已托管到 Cloudflare 的主域名（如 `xx.com`）。
2. **Account ID**：Cloudflare 后台右侧边栏或 **Workers & Pages** 概览页查看。
3. **API Token**（4 项最小权限，部署完可随时删除）：
   - `Zone → Zone → Read`
   - `Zone → DNS → Edit`
   - `Zone → Workers Routes → Edit`
   - `Account → Workers Scripts → Edit`

---

## 第二步：一键部署 Worker

推荐直接使用免 Python 的 Bash 脚本 [scripts/cf-worker-deploy.sh](../scripts/cf-worker-deploy.sh)（仅依赖 `bash`、`curl`、`openssl`，有 `jq` 自动优先使用），也保留了 Python 3 版本 [scripts/cf-worker-deploy.py](../scripts/cf-worker-deploy.py)。两者均幂等执行，只需 `--token` 和 `--domain`（自动获取 Zone ID 与 Account ID）：

```bash
bash scripts/cf-worker-deploy.sh \
  --token "<CLOUDFLARE_API_TOKEN>" \
  --domain "xx.com" \
  --random-path --random-header \
  --origin-protocol "https:" \
  --origin-port "8443" \
  --verify
```

常用参数（均支持对应 `CF_*` 环境变量）：

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--auth-token` | 自动生成 | 共享 HMAC 密钥，以 Worker `secret_text` 绑定存储 |
| `--auth-header` | `X-Client-Signature` | 自定义边缘认证请求头名称 |
| `--host-format` | `masked` | `masked`（密钥混淆 8 位 hex）或 `dashed`（`a-b-c-d`） |
| `--worker-name` | `edge-gateway` | Worker 脚本名称 |
| `--prefix` | `*` | 泛域名解析与路由前缀（免费版 Universal SSL 覆盖 `*.xx.com`） |
| `--origin-dns-suffix` | `nip.io` | 回源泛解析后缀，规避 CF Workers Error 1003（传 `""` 直连裸 IP） |
| `--origin-port` | `8443` | 覆盖回源端口（默认 `8443` HTTPS，客户端无需配置） |
| `--allowed-path` | `/api/v2/stream` | 限制仅转发指定路径（传 `""` 关闭限制） |
| `--allowed-ips` | 空 | 可选源站 IPv4 白名单（逗号分隔） |
| `--dry-run` | — | 仅打印生成的 Worker JS，不调用 Cloudflare API |

---

## 第三步：配置 `kot`

### 客户端 YAML（完整示例）

单域名直接使用 `domain` + `auth_token`；多账户容灾使用 `domains`，每个域名可单独配置各自的 Worker 认证秘钥（**注意：`auth_token` 是部署脚本输出的 Worker 认证秘钥，不是 Cloudflare 账户的 API Token**）：

```yaml
mode: client
psk: "your-strong-random-psk"
server_addr: "203.0.113.10:443"     # 非 CF 端口（如 :40443）会自动映射至 :443

transport: auto                     # 或 "xhttp"

xhttp:
  path: "/assets/sync"              # 建议与 Worker --allowed-path 一致
  plain_http: false
  insecure_skip_verify: true
  cf_dynamic:
    enabled: true
    auth_header: "X-App-Signature"  # 须与 Worker --auth-header 一致
    host_format: "masked"           # "masked"（默认）或 "dashed"
    preferred_ips: ["saas.sin.fan"] # 可选优选 IP / 优选域名
    auto_select_ip: true            # TCP+TLS 竞速并精确锁定 IP，缓存 5 分钟
    domains:
      - domain: "acct1.com"
        auth_token: "<部署 acct1.com Worker 生成的认证秘钥>"
      - domain: "acct2.com"
        auth_token: "<部署 acct2.com Worker 生成的认证秘钥>"
        auth_header: "X-Other-Sig"  # 可选：按域名覆盖
```

若多个 Worker 部署时传入了同一个 `--auth-token`，也可以把 `auth_token` 写在顶层，并在 `domains` 中简写域名字符串列表（如 `["acct1.com", "acct2.com"]`）。

修改后执行 `kill -HUP $(pidof kot)` 即可热重载生效。

### 服务端 YAML（默认推荐：`https:` `:8443` + 认证）

```yaml
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:443"
listen_ports: [8443, 2087, 2083, 2096]
share_port: true
transports: ["auto"]
xhttp:
  listen: ""                        # 留空自动选用 :8443（TLS + PSK/HMAC 认证）
  path: "/assets/sync"
  plain_http: false
```

---

## 注意事项

- **Cloudflare 支持的代理与回源端口**：
  - HTTPS：`443`、`2053`、`2083`、`2087`、`2096`、`8443`
  - HTTP：`80`、`8080`、`8880`、`2052`、`2082`、`2086`、`2095`
  - **重要提醒**：Cloudflare Worker **不允许**回源到非上述列表的任意高位端口（如 `:40443`）。因此 `kot init` 默认生成监听 **`443, 8443, 2087, 2083, 2096`**（全部兼容 Cloudflare HTTPS 回源）。
- **与已有 Web 服务（Caddy / Nginx / Go HTTPS）共存及端口复用**：
  - **`:443`（Fake-TCP + UDP）**：开启 `share_port: true` 时，`Fake-TCP`（`nfqueue 4430`）与 `udp-h3masq`（`nfqueue 4431`）均支持与现有 `:443` Web 服务共存——HMAC 鉴权通过走 `kot`，未认证/普通浏览流量原样放行回流至原 `:443` 服务。
  - **`xhttp` 默认 `:8443`（HTTPS + 认证）**：`xhttp.listen` 留空时，若 `:8443` 在监听端口中且空闲则优先使用 **`:8443`**（启用 TLS + `kot` PSK/HMAC 认证，**不再使用明文 `8080`**）；客户端留空 `origin_port` 即由 Worker 自动回源 `https:<ip>.nip.io:8443`（使用自签名证书时 Cloudflare SSL/TLS 模式需设为 **Full**，而非 Full (strict)）。
  - **回流 SSL**：`tls.fallback_addr`（裸 `host:port`）在 `xhttp` 反向回流时**默认走 HTTPS/SSL 并忽略证书错误**（`InsecureSkipVerify: true`），以兼容自签名/本地回环证书。
- **Error 1003 与 IPv4**：Cloudflare Workers `fetch()` 直连裸 IP 会返回 `403 error code: 1003`，脚本默认使用 `--origin-dns-suffix nip.io`（也可改用 `sslip.io`）规避。当前仅支持 IPv4 源站地址。
- **优选 IP 建议**：建议仅填入已验证吞吐稳定的优选 IP/域名（如搭配 `CloudflareST` 筛选），避免混入握手快但大流量限速/丢包的公共域名。
- **DNS 与时钟**：特定 A 记录优先级高于 `*`，不会影响根域名和灰云二级域名；客户端系统时钟偏差需控制在 `±30s` 内。
