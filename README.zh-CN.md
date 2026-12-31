<div align="center">

# kot

**高性能 IPv4/IPv6 全栈自治多传输代理（v3.0.0）：Fake-TCP + RFC 9000/9001 QUIC v1 UDP/H3 伪装 + XHTTP、内置 Mixed/TUN/TProxy/DNS/分流与 Clash 集成**

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#快速开始)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.zh-CN.md)

[English](README.md) | **简体中文**

</div>

---

`kot` 将 **KCP**、**原生零队头阻塞 UDP 数据报** 与 **三层传输容灾** 融合为一体：有特权时优先走有状态 **Fake-TCP**，无特权或缺少驱动/防火墙时自动跳过依赖并无缝降级至 **UDP/HTTP3-Masquerade** 或 **XHTTP**，服务端与客户端均开箱即用。

> [!IMPORTANT]
> **升级至 `v3.0.0`**：Fake-TCP 保持与 **`v2.1.2`** 客户端/服务端前向兼容（经 `ctrlOpInitV2` 能力位协商）；不支持旧版 `v1.x`。

## 核心亮点

- **全自动三级传输降级（`transport: auto`）**：`Tier-1 Fake-TCP`（`Chrome 155` / `Firefox 148` / `Safari 26.3`、`X25519MLKEM768`）→ `Tier-2 UDP/HTTP3-Masquerade`（真实 RFC 9000/9001 QUIC v1 Initial/Handshake/1-RTT AES-128-ECB HP、`QUICChrome_146` / `Firefox 148` / `Safari 26.3` 与 `X25519MLKEM768`，自动跳过 Caddy 等占用的 `:443` UDP 端口）→ `Tier-3 XHTTP`（HTTP/2+TLS 分离流）。
- **独立自治客户端（可选免外部 Clash）**：单端口 **Mixed** 入站（`SOCKS5` TCP+UDP / `SOCKS4` / `HTTP CONNECT` / `VLESS v0`）、OS **系统代理**托管（`--system-proxy`）、跨平台 **TUN**（`gVisor` netstack，`-tags lite` 自动裁剪）、Linux **TProxy**（独立 `inet kot_tproxy` 表）、防污染分流 **DNS/FakeIP**、TLS/HTTP/QUIC 嗅探、`.srs`/文本/内置**规则分流**及**信道感知多节点负载均衡**（`SRTT` + 丢包 + 有效带宽）。
- **原生零队头阻塞 UDP 与 Full-Cone NAT**：数据报帧绕过 KCP/smux 队头阻塞，支持微窗前向 XOR FEC 与 RFC 4787 Full-Cone NAT，覆盖 Mixed、TUN、TProxy、SOCKS5 与 VLESS UDP。
- **自适应抗丢包与端口跳跃**：默认开启 **Brutal/BBR `auto_tune`**、动态 **`auto_fec`**、RTT 感知包长丢包窗整形、O(1) 超大端口区间及平滑端口跳跃（UDP 零断流 `HopPort` / Fake-TCP 先建后拆）。
- **零配置最优默认与 `:443` 复用**：只需 `psk` 与地址即可启用 PQ TLS 1.3（`X25519MLKEM768`）、`auto-stripe`、网络漫游与 `SIGHUP` 热重载；支持 `share_port` 与 Clash `/clash.yaml`、`/proxies.yaml`、`/status.json`。

---

## 快速开始

从 **[GitHub Releases](https://github.com/filefox/kot/releases/latest)** 下载预编译包（源码编译见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#从源码编译)）。

> **无需区分是否 root / 管理员**：服务端与客户端均使用同一命令部署，程序自动检测环境并跳过不支持的 Fake-TCP、驱动或防火墙依赖（按 `Tier-1 → Tier-2 → Tier-3` 自动连接）。仅当明确需要 Fake-TCP 时，传入 `--require-faketcp`（Windows 为 `-RequireFakeTCP`）即可自动申请提权。

### 方式 A：`kot://` 命令行（4 行直连）

```bash
# 服务端：生成最小配置与 kot:// URI（默认 auto，支持 --listen-ports 40000-45000）
kot init --host node.example.com -o server.yaml
kot server -c server.yaml

# 客户端：直接用 URI 启动（无需配置文件；支持 --mixed / --tun / --system-proxy / --routing-mode）
kot run "kot://..."
kot run --mixed 127.0.0.1:7890 --system-proxy "kot://..."
```

运行中修改 YAML 后可执行 `kill -HUP $(pidof kot)` 零停机热重载。

### 方式 B：一键部署脚本（全平台免区分权限）

**Linux**（支持 `server` / `client` / `client --append` / `status` / `uninstall`，无 root 自动使用 `~/.local/bin` 与 Port `8443`）：

```bash
./scripts/deploy.sh server --listen-ports 40443 --no-bench
./scripts/deploy.sh client --server node.example.com --psk "<服务端PSK>" --name jp
# 若明确要求 Fake-TCP（会自动尝试 sudo 提权）：
./scripts/deploy.sh server --require-faketcp --port 443 --listen-ports 40443 --no-bench
```

**Windows**（自动识别管理员与普通用户，缺少 WinDivert/Npcap 或防火墙时自动跳过）：

```powershell
.\install-windows.ps1 -ServerAddr "jp=node.example.com" -ServerPorts "40443" -PSK "<服务端PSK>" -OpenClash
.\install-windows.ps1 -RequireFakeTCP -ServerAddr "jp=node.example.com" -PSK "<服务端PSK>"
.\install-windows.ps1 -Status   # 或 -Uninstall
```

**macOS**（已在 Apple Silicon 真机实测验证；非 root 自动装为用户 `LaunchAgent`，root/sudo 解锁 `/dev/bpf` Tier-1 Fake-TCP + `pf` 防 RST 与 `utun` TUN）：

```bash
./install-macos.sh --hosts "jp=node.example.com" --server-ports "40443" --psk "<服务端PSK>" --open-clash
./install-macos.sh status       # 或 uninstall
```

客户端默认暴露 Clash 订阅与状态接口：`http://127.0.0.1:18080/clash.yaml`、`/merge.yaml`、`/proxies.yaml`、`/status.json`。

---

## 最小配置与常用参数

只需 3 行即可启用全部最优默认（`transport: auto`、`tls.enabled: true`、`kcp.mode: brutal`、`auto_tune`、`auto_fec`、`datagram`、`drop_window`、`port_hop`）：

```yaml
# 最小客户端（默认监听 SOCKS5 127.0.0.1:1080）
psk: "your-strong-random-psk"
server_addr: "node.example.com:443"
```

```yaml
# 最小服务端（无 root 自动运行 UDP + XHTTP；有 root 同端口运行 Fake-TCP + UDP）
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:8443"
```

| 参数 | 适用端 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `psk` | 双端 | — | 必填预共享密钥（两端一致） |
| `listen_addr` / `listen_ports` | 服务端 | `[::]:443` / 空 | 主监听地址与额外端口/区间（如 `["40000-45000"]`） |
| `server_addr` / `server_ports` | 客户端 | — / 空 | 服务端地址与额外端口/区间（供选优与端口跳跃） |
| `transport` / `transports` | 客 / 服 | `auto` / `["auto"]` | `auto`、`faketcp`、`udp`、`xhttp` |
| `share_port` | 服务端 | `true` | Linux Fake-TCP `:443` 端口复用（无特权自动关闭） |
| `tls.enabled` / `tls.sni` | 双端 | `true` / `www.microsoft.com` | PQ TLS 1.3 伪装开关与 SNI |
| `kcp.mode` / `kcp.bandwidth_mbps` | 双端 | `brutal` / `0` | 拥塞控制与初始速率（`0` 为自适应起速） |
| `kcp.data_shards` / `parity_shards` | 双端 | `10` / `3` | 基础 FEC 分片（`0/0` 关闭，`auto_fec` 默认开启） |
| `stripe_conns` | 客户端 | `auto` | 单流多管道条带数（`auto`、`1` 或 `2–8`） |
| `mixed.listen` / `sysproxy.enabled` | 客户端 | 空 / `false` | 单端口 SOCKS5/SOCKS4/HTTP/VLESS 入站与系统代理自动托管 |
| `tun.enabled` / `tproxy.enabled` | 客户端 | `false` / `false` | 内置 gVisor TUN（完整版）或 Linux TProxy（推荐 `-tags lite` 软路由版） |
| `dns.listen` / `routing.balancer` | 客户端 | 空 / `auto` | 分流 DNS/FakeIP 监听与信道感知负载均衡（`auto`/`fallback`/`round-robin`） |
| `datagram.enabled` / `port_hop.enabled` | 双端 / 客 | `true` / `true` | 原生零队头阻塞 UDP 与平滑端口跳跃 |

完整示例见：[服务端](configs/server.example.yaml) · [独立自治客户端（Mixed/TUN/TProxy/DNS/分流）](configs/client.standalone.example.yaml) · [单节点客户端](configs/client.example.yaml) · [多节点 Clash](configs/client.clash-multi.example.yaml) · [Windows Clash](configs/client.windows-clash.example.yaml) · [macOS Clash](configs/client.macos-clash.example.yaml)。

### 推荐 Cloudflare 泛域名优选配置（绕过丢包 / 被墙 IP）

使用免 Python 一键脚本部署 Worker（`bash scripts/cf-worker-deploy.sh --token <TOKEN> --domain example.com --random-path --random-header --verify`），并搭配优选域名 **`saas.sin.fan`**（第三方社区维护，业务载荷仍由内层 X25519+PSK AEAD 端到端加密；也可替换为 `CloudflareST` 筛选出的自有优选 IP）：

```yaml
transport: auto                   # Tier-1 Fake-TCP -> Tier-2 UDP -> Tier-3 CF XHTTP
xhttp:
  path: "/assets/sync"            # 与 Worker --allowed-path 保持一致
  cf_dynamic:
    enabled: true
    domain: "example.com"
    auth_token: "<WORKER_SECRET>"
    auth_header: "X-Client-Signature"
    host_format: "masked"
    preferred_ips: ["saas.sin.fan"]   # 实测低延迟高吞吐优选入口
    auto_select_ip: true
```

多账户 `domains`（`429` 额度故障转移）与 Error 1003 说明详见 [Cloudflare 泛域名动态解析](docs/cloudflare-xhttp.zh-CN.md)。

---

## 文档导航

- **[性能基准测试](docs/benchmarks.zh-CN.md)** — 丢包扫频、极限带宽、冷/热连接与公网实测
- **[系统架构与源码编译](docs/architecture.zh-CN.md)** — 多传输层架构、协议细节与零 CGO 编译
- **[带宽调优与自适应指南](docs/bandwidth-tuning.zh-CN.md)** — `bandwidth_mbps` / `max_bandwidth_mbps` 与测速脚本
- **[Clash 集成与防火墙](docs/clash-and-firewall.zh-CN.md)** — `/status.json`、OpenClash 接入与 WinDivert/RST 规则
- **[Cloudflare 泛域名动态解析（XHTTP）](docs/cloudflare-xhttp.zh-CN.md)** — Worker 一键部署、HMAC 认证、`packet-up`、优选 IP 与多域名容灾

## 协议参考与许可

独立洁净室实现（`kot-*` 原创线格式），概念参考 [KCP](https://github.com/xtaci/kcp-go)、[smux](https://github.com/xtaci/smux)、[Hysteria Brutal](https://v2.hysteria.network/)、RFC 9000（QUIC）、FIPS 203（ML-KEM-768）、RFC 8305（Happy Eyeballs）、RFC 4787（Full-Cone NAT）、Tetrys（RFC 9407）、BBRv2/v3 及 uTLS（完整清单见 [架构文档](docs/architecture.zh-CN.md#参考的开源协议与研究)）。

**开源许可**：**MPL-2.0** — 详见 [LICENSE](LICENSE)。
