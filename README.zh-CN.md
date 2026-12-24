<div align="center">

# kcp-over-tcp

**高性能 IPv4/IPv6 KCP-over-FakeTCP 代理：TLS 1.3 伪装、内核原生 `:443` 端口复用、自适应 FEC 与全平台 Clash 接入**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#快速开始)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.zh-CN.md)

[English](README.md) | **简体中文**

</div>

---

`kcp-over-tcp` 将 **KCP**（ARQ + 自适应 Reed-Solomon FEC）封装在 **有状态 Fake-TCP** 传输层中，支持 **IPv4 / IPv6** 与 **Xray REALITY 风格 TLS 1.3 伪装**，在高丢包或 UDP 限速网络下规避 TCP-over-TCP 熔断与内核 `RST` 风暴。

## 核心特性

- **双栈 Fake-TCP 传输**：完整三次握手、RFC 1982 序列号推进、动态窗口/`PSH`、抖动保活及 AEAD 认证优雅关闭（`KFIN`）。支持 IPv4/IPv6 混合多节点与全平台路由/NDP 网关 MAC 自动发现及防 `RST` 规则（`nftables` / `iptables` / `netsh` / `pf`）。
- **内核原生端口复用（`share_port: true`，Linux `:443` 默认开启）与单进程多端口（`listen_ports`，`v1.6.2`）**：纯 Go `NFQUEUE`（`--queue-bypass`）+ `conntrack mark` 与同端口 Caddy / Nginx / Xray 原生共存。未认证流量原样走内核协议栈；显式设置 `share_port: false`（或 `--no-share-port`）可切回独占端口 raw 表模式，也可通过 `listen_ports` 配置单进程多端口监听（自动拆分共享 `NFQUEUE` 与独占防 `RST` 端口）。
- **域名 `server_addr` 与定时 DNS 热切换（`v1.6.1`）**：客户端支持 `域名:端口`、纯域名（默认 `:443`）、无端口 IP（默认 `:443`）、`IPv4:端口`、`[IPv6]:端口`。域名节点默认每 `dns_refresh_interval`（`60s`）探测一次，支持轮询防抖与故障保持；IP 变更时自动热切换 `rawlink`、防火墙规则、连接池与 Clash 防环路规则。
- **TLS 1.3 伪装与主动探测回落**：Chrome 155 `ClientHello` 指纹、1-RTT X25519 + PSK 鉴权、多段 `ServerHello` / `17 03 03` 分帧、8128 包防重放窗口，以及扫描探测透明回落真站（`tls.fallback_addr`）。
- **Brutal 线速平滑、混合 `auto_tune`、自适应 FEC 与自动条带化（`v1.6.2`）**：融合 **BBRv3 / PCC Vivace / GCC Trendline / 昼夜 Careful Resume** 的实时带宽调优（自动适配白天/晚高峰丢包、硬限速 Policer 与 BGP RTT 切换），双向带宽/`max_bandwidth_mbps` 协商，零空算动态 FEC（`0%–95%`，`kcp.auto_fec` 默认开启，含 `ext-loss` 回滚），Type-II RS-HARQ 增量冗余补包，以及按丢包/带宽/RTT 动态调整的 `stripe_conns: auto`（交互低流量保持 `1` pipe，大流量或高延迟低利用率下自动扩展 `1..8`）。
- **低开销管线与 Clash 集成**：零分配 `kcp-go` 快路径、`SYS_SENDMMSG`、原地 AEAD（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`）、按网卡共享 `RawLink` + `ClientMux`，提供 `fastcgo` / 静态 `TPACKET_V3` / Windows Npcap / macOS `/dev/bpf`（Demo），内置 VLESS、HTTP、SOCKS5、TCP 转发及 `/clash.yaml` `/merge.yaml` `/proxies.yaml`。

---

## 快速开始

从 **[GitHub Releases](https://github.com/filefox/kcp-over-tcp/releases/latest)** 下载预编译包（源码编译见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#从源码编译)）。

### 1. Linux 服务端

```bash
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 默认监听 [::]:443 并开启 share_port: true（与 Caddy/Nginx/Xray 原生共存）
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com

# 可选参数：
#   --auto-bandwidth     自动测速并配置 bandwidth_mbps / burst
#   --no-share-port      关闭端口复用，使用传统 raw 表防 RST 规则
#   --no-cgo             使用纯 Go 静态版（适用于 glibc < 2.32 / Alpine）
```

> 建议在服务端和客户端均显式配置 `kcp.max_bandwidth_mbps`（如 `200`、`300`、`1000`、`2500`）以匹配实际端口上限，避免硬限速线路过度探测。

### 2. Linux 客户端 / OpenClash 网关

```bash
# 支持域名（默认 :443）、域名:端口、IPv4:端口 或 [IPv6]:端口
sudo ./scripts/deploy.sh client \
  --server node.example.com \
  --psk "<服务端PSK>" \
  --sni www.microsoft.com \
  --name jp \
  --vless-port 10811 \
  --clash-port 18080

# 增量追加更多节点（同一进程，支持 IPv4/IPv6/域名混合与独立 PSK/SNI）
sudo ./scripts/deploy.sh client --append --server '[2001:db8::20]:443' --psk "<第二个PSK>" --name hk

# 状态与卸载
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

仅需本地 SOCKS5/HTTP 代理（不用 Clash）时，传 `--socks5-port 1080 --http-port 10821 --vless-port "" --clash-port ""`。

### 3. Windows 客户端 + Clash

解压 `kcp-over-tcp-windows-amd64.zip`，双击 **`一键安装.bat`** 或在 PowerShell 执行：

```powershell
.\install-windows.ps1 -ServerAddr "jp=jp.example.com,hk=203.0.113.20:443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash
.\install-windows.ps1 -Append -ServerAddr "sg=[2001:db8::30]:443" -PSK "<第二个PSK>"
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

本机订阅地址：`http://127.0.0.1:18080/clash.yaml`、`/merge.yaml`、`/proxies.yaml`。

### 4. macOS 客户端（Demo 版，未经真机实测）

解压 `kcp-over-tcp-darwin-arm64-demo.tar.gz`（或 `amd64`），仅支持客户端，需 `sudo`：

```bash
sudo ./install-macos.sh --hosts "jp=jp.example.com,hk=203.0.113.20:443" --psk "<服务端PSK>" --open-clash
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## 文档导航

| 文档 | 内容 |
| :--- | :--- |
| **[性能基准测试与历史演进](docs/benchmarks.zh-CN.md)** | 丢包扫频、极限带宽、CPU/内存与带宽缩放基线 |
| **[系统架构与源码编译](docs/architecture.zh-CN.md)** | Fake-TCP / TLS 1.3 / FEC 原理与各平台编译指南 |
| **[带宽调优与昼夜自适应指南](docs/bandwidth-tuning.zh-CN.md)** | `bandwidth_mbps` / `max_bandwidth_mbps`、混合 `auto_tune` 昼夜自适应与 `bench-bandwidth.sh` |
| **[Clash 集成与防火墙](docs/clash-and-firewall.zh-CN.md)** | OpenClash / Mihomo 接入与防内核 `RST` 规则 |

## 配置示例

- [configs/server.example.yaml](configs/server.example.yaml) — Linux 服务端（`share_port: true`、`[::]:443`、TLS 1.3、Brutal、`auto_fec`）
- [configs/client.example.yaml](configs/client.example.yaml) — 单节点 SOCKS5/HTTP 客户端
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — 多节点 VLESS 网关 + OpenClash
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows 桌面端 + Clash
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS 桌面端（Demo）+ Clash

## 开源许可

**AGPL-3.0** — 详见 [LICENSE](LICENSE)。
