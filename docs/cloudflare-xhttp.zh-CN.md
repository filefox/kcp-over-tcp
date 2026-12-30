# Cloudflare 泛域名动态解析（Tier-3 XHTTP）

[English](cloudflare-xhttp.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

`kot v3.0.0` 在 **Tier-3 XHTTP** 传输层内置了 **Cloudflare 泛域名动态解析（`xhttp.cf_dynamic`）** 开关。开启后，客户端不再直接连接存在丢包或阻断的源站 IPv4 地址，而是将目标 IP 经 `auth_token` 密钥混淆为无明显特征的 8 位十六进制子域（默认 `host_format: "masked"`，如 `a3f912c4.xx.com`），携带**紧凑 base64url HMAC-SHA256 认证头**（默认中性头名 `X-Client-Signature`，支持按用户自定义），经由 Cloudflare Anycast 边缘节点与自定义 Worker 校验后自动回源。

```text
kot 客户端 (xhttp.cf_dynamic.enabled: true)
   │  HTTPS: https://a3f912c4.xx.com:443/assets/sync?s=...
   │  Header: X-Client-Signature: <64-char base64url opaque token>
   │  Header: X-Request-Token: <inner auth token>
   ▼
Cloudflare Edge (Anycast + Universal SSL *.xx.com)
   │  Workers Route: *.xx.com/*
   ▼
Cloudflare Worker (edge-gateway，零 kot 特征；校验失败统一返回 404 Not Found)
   │  解码子域 → 校验内网/白名单 → 剥离认证头 → fetch(1-2-3-4.nip.io, redirect: "manual")
   ▼
kot 服务端 (Tier-3 XHTTP，有状态防重放 + X25519/PSK AEAD)
```

---

## 安全与去特征设计（防滥用与防批量封堵）

1. **零产品特征**：
   - 默认 Worker 名称改为中性 `edge-gateway`；部署生成的 JS 源码与错误响应中**不包含任何 `kot`、`xhttp`、`cf_dynamic`、`1-2-3-4` 字样**。
   - **内层 XHTTP 认证头**默认由旧版 `X-Kot-Auth` 升级为中性 `X-Request-Token`（服务端向后兼容旧头，客户端只发中性头）。
   - **外层 Worker 认证头**默认使用中性 `X-Client-Signature`，并支持通过 `auth_header` / `--auth-header` 按用户自定义（如 `X-Trace-Sig`、`X-App-Token`），避免统一头名特征。
2. **紧凑不透明令牌格式（无固定点分结构）**：
   - `auth_token` 与隧道 `psk` 完全隔离，以 Cloudflare Worker **`secret_text` Secret 绑定**存储。
   - 每次 `GET` / `POST` 打包 `[4B uint32 bucket][12B random nonce][32B HMAC-SHA256]`（共 48 字节），经无填充 `base64url` 编码为 **64 位 URL 安全随机感字符串**（无 `.` 分隔符），外观等同普通会话令牌/API Key。
   - 签名原文：`"edge-gw-v1\0" + METHOD + "\0" + hostname + "\0" + pathname + "\0" + bucketBE(4B) + nonce(12B)`，绑定方法、子域与路径，30 秒时间桶容忍 `±1` 桶时钟偏移。
   - 回源前自动**剥离认证头**，不会泄露给源站。
3. **密钥混淆子域（`host_format: "masked"` 默认）**：
   - 将 IPv4 4 字节与 `SHA-256("hm-v1\0" + auth_token)[:4]` 异或后输出 8 位小写十六进制（如 `a3f912c4.xx.com`）。
   - 不同用户即使回源到同一 IP，得到的子域也完全不同，且 DNS / TLS SNI 中不暴露明文 IPv4 结构。
   - 如需兼容自定义 `1-2-3-4.xx.com` 脚本，可显式设置 `host_format: "dashed"`（脚本参数 `--host-format dashed`）。
4. **统一静默 `404 Not Found`（封堵探测预言机）**：
   - 未配置 Secret、请求方法不符、路径不符、认证失败/过期、子域格式非法、命中内网/保留 IP 或不在 `ALLOWED_IPS` 白名单中时，Worker **全部返回完全相同的 `404 Not Found`**，避免泄露任何代理或校验逻辑。
5. **可选限制与防 SSRF**：
   - 支持 `ALLOWED_PATH`（默认 `/api/v2/stream`，建议部署时搭配自定义 `xhttp.path` 使用）、`ALLOWED_IPS`（可选源站 IPv4 白名单）、内网/CGNAT/链路本地/组播 IP 拦截以及 `redirect: "manual"`。

> [!NOTE]
> Cloudflare Worker 为无状态边缘执行，负责时间窗 HMAC 与请求参数绑定校验；完整的有状态 `nonce` 去重防重放由 `kot` 服务端自身的防重放缓存（`reqNonceCache`）完成。

---

## 第一步：在 Cloudflare 后台准备 3 个参数

1. **域名（Domain）**：已托管到 Cloudflare 的主域名，例如 `xx.com`。
2. **Account ID**：在 Cloudflare 后台首页右侧边栏或 **Workers & Pages** 概览页查看。
3. **API Token**：进入 **My Profile → API Tokens → Create Token → Create Custom Token**，配置以下 **4 项最小权限**：
   - `Zone` → `Zone` → `Read`（用于读取 Zone ID）
   - `Zone` → `DNS` → `Edit`（用于创建/更新泛域名 A 记录）
   - `Zone` → `Workers Routes` → `Edit`（用于绑定 Worker 路由）
   - `Account` → `Workers Scripts` → `Edit`（用于上传并部署 ES Module Worker 及绑定 Secret）

> [!TIP]
> 部署完成后，你可以在 Cloudflare 后台随时吊销/删除该 API Token，不会影响已部署的 Worker 和路由运行。

---

## 第二步：使用一键脚本部署 Worker

仓库已提供零第三方依赖（仅使用 Python 3 标准库）的一键部署脚本：[scripts/cf-worker-deploy.py](../scripts/cf-worker-deploy.py)。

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

常用可选参数（也支持环境变量 `CF_API_TOKEN`、`CF_ACCOUNT_ID`、`CF_DOMAIN`、`CF_AUTH_TOKEN`、`CF_AUTH_HEADER`、`CF_HOST_FORMAT`、`CF_WORKER_NAME`、`CF_SUBDOMAIN_PREFIX`、`CF_ORIGIN_PROTOCOL`、`CF_ORIGIN_PORT`、`CF_ORIGIN_DNS_SUFFIX`、`CF_ALLOWED_PATH`、`CF_ALLOWED_IPS`）：

- `--auth-token "<CUSTOM_SECRET>"`：自定义密钥（留空自动生成 32 字节随机值；升级 Worker 时传入原值可保持客户端兼容）。
- `--auth-header "<HEADER_NAME>"`：自定义认证请求头（默认 `X-Client-Signature`，建议每套部署自定义）。
- `--host-format masked|dashed`：默认 `masked`（密钥混淆 8 位 hex），兼容旧格式时可选 `dashed`。
- `--origin-dns-suffix "nip.io"`：Worker 回源使用的泛解析后缀（默认 `nip.io`，也可设为 `sslip.io`），用于规避 Cloudflare Workers `fetch("http://<裸 IP>")` 触发 **Error 1003**；传 `""` 则直连裸 IP。
- `--allowed-path "/assets/sync"`：限制仅转发指定路径（默认 `/api/v2/stream`，建议自定义路径降低特征重合；传 `""` 关闭限制）。
- `--allowed-ips "203.0.113.10,198.51.100.20"`：可选源站 IPv4 白名单。
- `--dry-run`：仅预览生成的 Worker JS 代码，不调用 Cloudflare API。

---

## 第三步：配置 `kot` 客户端与服务端

### 客户端 YAML 配置

```yaml
mode: client
psk: "your-strong-random-psk"
server_addr: "203.0.113.10:443"   # 也可以是会解析到 IPv4 的域名

transport: auto                   # 或 xhttp

xhttp:
  path: "/assets/sync"            # 建议与 Worker --allowed-path 保持一致
  plain_http: false               # 客户端连 Cloudflare 默认走 HTTPS
  insecure_skip_verify: true      # 也可设为 false 以校验 CF Universal SSL 证书
  cf_dynamic:
    enabled: true                 # 开关类型：true 开启 / false 关闭（默认 false）
    domain: "xx.com"              # 泛域名主域名
    auth_token: "<部署脚本输出的 AUTH_TOKEN>"
    auth_header: "X-App-Signature" # 须与 Worker --auth-header 一致
    host_format: "masked"         # 须与 Worker --host-format 一致（masked / dashed）
```

修改配置后，执行 `kill -HUP $(pidof kot)` 即可热重载生效。

### 服务端 YAML 配置说明

如果 Worker 使用 `--origin-protocol "http:"` 回源：

```yaml
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:8080"
transports: ["xhttp"]
xhttp:
  listen: "0.0.0.0:8080"
  path: "/assets/sync"
  plain_http: true                # 与 Worker 的 ORIGIN_PROTOCOL: "http:" 对应
```

   - 开启 `cf_dynamic` 时，客户端会自动切换为兼容 Cloudflare 的 **`packet-up` 分包上行模式**（`GET ?s=<id>&m=p` 保持长流实时 Flush，`POST ?s=<id>&seq=<n>` 以精确 `Content-Length` 并发流水线上行，服务端按 `seq` 乱序重组），彻底避免 Cloudflare 缓冲无 `Content-Length` 流式 `POST` 造成的 `504 pair timeout`。

## 第四步：结合 Cloudflare 优选 IP 优化（强烈推荐）

开启 `cf_dynamic` 后，客户端默认通过 DNS 解析到 Cloudflare 分配的普通边缘节点（国内线路有时绕美高延迟）。通过配置 `preferred_ips` 可**直接连接优选 IP / 优选域名**，同时保持 TLS SNI、HTTP `Host`、`X-Client-Signature` HMAC 仍为混淆后的泛域名：

```yaml
xhttp:
  path: "/assets/sync"
  cf_dynamic:
    enabled: true
    domain: "xx.com"
    auth_token: "<部署脚本输出的 AUTH_TOKEN>"
    auth_header: "X-App-Signature"
    host_format: "masked"
    # 支持 IPv4、IPv6 或优选域名（可选 :端口 覆盖 server_addr 端口）
    preferred_ips:
      - "104.16.132.229"
      - "172.64.155.209"
      - "cf.example.com:443"
    auto_select_ip: true   # 默认 true：并发 TCP+TLS 握手竞速选出最快节点并缓存 5 分钟，失败自动淘汰重选
```

- 可搭配 `CloudflareST` 等测速工具定期更新 `preferred_ips`，再执行 `kill -HUP $(pidof kot)` 零停机热重载。
- 若只填 1 个优选 IP，则直接连接、无额外探测开销；若填多个且 `auto_select_ip: true`，首次建连会并发竞速 **TCP+TLS 握手**（不消耗 Worker 请求额度，可准确避开“TCP 很快但 TLS 缓慢/丢包”的边缘节点）并缓存 5 分钟。

### 多泛域名故障转移（突破单账户每日 Worker 请求上限）

Cloudflare 免费账户每天有 10 万次 Workers 请求上限（超限返回 `429 Too Many Requests`）。通过配置 `domains:` 列表，可将多个不同 Cloudflare 账户的泛域名组成容灾池，单个达到上限或异常时自动切换到下一个：

```yaml
xhttp:
  path: "/assets/sync"
  cf_dynamic:
    enabled: true
    # 以下为公共默认值，domains[] 中未单独指定的项会自动继承
    auth_header: "X-App-Signature"
    host_format: "masked"
    preferred_ips: ["saas.sin.fan"]
    auto_select_ip: true
    domains:
      - domain: "acct1.com"
        auth_token: "<账户1的 AUTH_TOKEN>"
      - domain: "acct2.com"
        auth_token: "<账户2的 AUTH_TOKEN>"
        auth_header: "X-Other-Sig"   # 可选：按域名覆盖
        preferred_ips: ["104.16.132.229"]
```

- 命中 **`429`**（每日限额耗尽）：自动将该域名冷却 **30 分钟**，并**立即重试切换**到下一个健康域名；`packet-up` 上行 `POST` 中途遇到 `429` 同样会标记冷却。
- 命中 `5xx` / `403` / `404` / 网络错误：冷却 **2 分钟** 并自动切换。
- 若多个域名共用同一 `auth_token`，也可直接简写为字符串列表（如 `domains: ["acct1.com", "acct2.com"]`）。
- 全部域名都在冷却时，优先尝试最早过期的域名以便在 UTC 00:00 额度重置后自动恢复。

---

## 注意事项与实测结论

1. **DNS 冲突与 Universal SSL**：
   - 特定 A 记录优先级高于 `*`，默认路由 `*.xx.com/*` 不会影响根域名 `xx.com` 或其他灰云（未代理）二级域名。
   - Cloudflare 免费版 Universal SSL 仅覆盖一级泛域名 `*.xx.com`，不覆盖二级泛域名 `*.p.xx.com`。
2. **Cloudflare 支持的代理端口**：
   - HTTPS：`443`、`2053`、`2083`、`2087`、`2096`、`8443`
   - HTTP：`80`、`8080`、`8880`、`2052`、`2082`、`2086`、`2095`
3. **IPv4、时钟同步与 Error 1003（已实测）**：
   - 当前泛域名编码仅支持 IPv4 目标地址（IPv6 会明确报错）。
   - 认证使用 30 秒时间桶（允许 `±1` 桶偏差），请确保客户端系统时间基本准确。
   - 实测 Cloudflare Workers 直接 `fetch("http://<裸 IP>")` 会返回 **403 `error code: 1003`**；默认 `--origin-dns-suffix nip.io` 将回源主机名转为 `1-2-3-4.nip.io`（也可改用 `sslip.io`）即可成功回源。
