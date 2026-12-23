<div align="center">

# kcp-over-tcp

**高性能 IPv4/IPv6 KCP-over-FakeTCP 代理：Xray REALITY 风格 TLS 1.3 伪装、自适应 FEC、零分配管线与全平台 Clash 接入**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#快速开始一键部署)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.zh-CN.md)

[English](README.md) | **简体中文**

</div>

---

`kcp-over-tcp` 将 **KCP**（快速 ARQ + 自适应 Reed-Solomon FEC）封装在 **有状态伪造 TCP（Fake-TCP）** 传输层中，原生支持 **IPv4 与 IPv6 隧道传输**并结合 **Xray REALITY 风格 TLS 1.3 伪装**，在高丢包跨国宽带与 UDP 限速/QoS 网络环境下实现低延迟、高单线程吞吐代理，彻底规避 TCP-over-TCP 熔断与内核 `RST` 风暴。

## 核心特性

- **IPv4 / IPv6 双栈有状态 Fake-TCP 与 L3/L4 拟真**：完整模拟 TCP 三次握手（`SYN`/`SYN-ACK`/`ACK`）、RFC 1982 序列号推进、动态 `PSH` 与接收窗口、随机化 IPv4 ID / 稳定 IPv6 Flow Label、抖动 NAT 保活及优雅 `FIN|ACK` 挥手。原生支持 IPv6 隧道传输（`listen_addr: "[::]:443"`、`server_addr: "[2001:db8::10]:443"`）、全平台 IPv6 路由与 NDP 网关 MAC 自动发现（Linux Netlink `RTM_GETNEIGH`、Windows `netsh`、macOS `ndp`）、IPv6 cBPF/libpcap 过滤及 `ip6tables` / `nftables` / `pf inet6` / `netsh` 防 `RST` 规则，且单进程多节点客户端支持 IPv4 与 IPv6 混合配置。
- **内核原生端口复用（`share_port: true`，Linux `:443` 默认开启）**：通过纯 Go 零 CGO Linux `NFQUEUE`（`fail-open bypass`）+ `conntrack mark` 与同端口现有 TCP 服务（如 `:443` 上的 Caddy / Nginx / Xray）原生共存。未认证流量直接走内核协议栈回落现有服务，已认证 `kcp-over-tcp` 握手通过抓取内核出站 `SYN-ACK`（兼容网卡 TX `CHECKSUM_PARTIAL` 校验和卸载）透明劫持。如需独占端口使用传统 raw 表防 `RST` 规则，显式设置 `share_port: false`（或 `--no-share-port`）。
- **Xray REALITY 风格 TLS 1.3 深度伪装与主动探测回落**：Chrome 155 `ClientHello` 指纹（对齐 `refraction-networking/utls` `HelloChrome_155` 与 Xray `hellochrome_155`，JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`：含 `X25519MLKEM768`、`ML-DSA-44/65/87`、新版 ALPS `0x44cd`、`trust_anchors`、`GREASE ECH`、多段乱序重组与 1-RTT X25519 + PSK 鉴权）、~3–4 KB 多段真实体量 `ServerHello`、虚拟多段 `17 03 03` 分帧、8128 包防重放窗口，以及主动探测真实站点透明回落（`tls.fallback_addr`，对外返回真站 X.509 证书链与 HTTP/2，合法流量 0 开销）。
- **Brutal 线速平滑、动态多档自适应 FEC（0%–95%）、Type-II RS-HARQ 与自动条带化（`stripe_conns: auto`）**：客户端全槽位共享按 IP 聚合的 Brutal **以太网线速**令牌桶（计入 L2/L3/L4/TLS 头 + FEC + 重传）+ 纯 ACK 零延迟直通、拥塞/队列 RTO 感知退避（支持冷启动自动下探低于 `bandwidth_mbps`）、低丢包链路微突发平滑（`<3%` 丢包收紧至 `16–24 KiB`）与 `probe-accept` 余量上限保护、加密通道双向带宽与初始 FEC 自动协商（支持 `max_bandwidth_mbps` 硬上限协商取 `min(服务端, 客户端)`）、**零空算多档自适应 FEC（`kcp.auto_fec` 默认开启：低丢包降至 0% 时跳过 RS 编码，拥塞排队不误升档）**、**Type-II RS-HARQ 增量冗余补包（`capHARQ = 0x20` 能力协商向下兼容：带外 NACK 触发去重高序号 parity 补发，耗尽后自动回退 ARQ）**、**默认全自动 `stripe_conns: auto`（`<2 Mbps` 交互低流量保持 `1` pipe 防跨管道乱序，大流量按实时预 FEC 丢包率、瓶颈带宽、RTT 与拥塞状态自动在 `1..8` 管道间切换，含降档滞回与按需懒拨号）**，以及受丢包与 RTT 门控的 **MPTCP 风格慢管道队头重投（`ctrlOpCaps`）**。
- **低 CPU、低内存零分配热路径（`0 B/op, 0 allocs/op`）**：定制优化 `kcp-go`（`O(1)` `parse_ack`、`O(K+N)` 批量 `parse_fastack_batch`、`IKCP_FLUSH_NEW` 队尾快发与 8 槽位零 map `fecDecoder`）；Linux `SYS_SENDMMSG` 批量发包 + `PACKET_QDISC_BYPASS`；64-bit 硬件进位链 IPv4/IPv6/TCP 校验和；`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` 批量封包、原地 AEAD 解密与 RX 无锁热路径；多端点网关按网卡共享单 `RawLink` + `ClientMux` 与小内存主机自适应 `GOMEMLIMIT`；支持 `fastcgo` 汇编调用、纯 Go `TPACKET_V3` 静态版、零 CGO Windows Npcap 单文件版及纯 Go macOS `/dev/bpf` + `pf` **Demo** 客户端。
- **原生 VLESS / HTTP / SOCKS5 / Clash 生态集成**：单进程多节点汇聚，支持为每个节点独立暴露 VLESS、本地 HTTP/HTTPS（`CONNECT`）、SOCKS5 与 TCP 转发端口（均支持访问 IPv4/IPv6 目标），并内置 `/clash.yaml`、`/merge.yaml`、`/proxies.yaml` 订阅接口与自动 `IP-CIDR` / `IP-CIDR6` 防环路规则，无缝对接 OpenClash、Clash Verge Rev 与 Mihomo Party。

---

## 快速开始（一键部署）

> **获取方式**：请从 **GitHub Releases** 下载对应平台的预编译发布包（无需安装 Go 编译环境，包内已包含预编译二进制、`scripts/deploy.sh` 与 `scripts/bench-bandwidth.sh`；如需自行编译请见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#从源码编译)）。

### 1. 部署 Linux 服务端

> **提示**：`deploy.sh` 会自动识别解压目录中的预编译二进制并内置省流带宽测试（≤60M 小口仅耗 ~3 MiB，>60M 大口 ~43 MiB）。未传 `--bandwidth` 时交互提示 `[y/N]` 是否自动测速（回车默认跳过、零测试流量使用 `250 Mbps`），也可加 `--auto-bandwidth` 直接自动测速配参。

```bash
# 1) 从 GitHub Releases 拉取最新版发布包（x86_64；ARM64 请替换为 kcp-over-tcp-linux-arm64.tar.gz）
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) 一键部署服务端（默认监听 :443 并开启 share_port: true，与 Caddy/Nginx/Xray 原生共存；动态多档 FEC 自动生效）
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com

# 可选：自动轻量测速并按稳态结果配参（波动过大时支持 --bench-detailed）
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com --auto-bandwidth

# 可选：独占端口关闭端口复用（使用传统 raw 表防 RST 规则）
sudo ./scripts/deploy.sh server --no-share-port --port 40443 --sni www.microsoft.com

# 可选：老系统（glibc < 2.32）/ 小内存 / Alpine 使用零依赖纯 Go 静态版（自动选 kcp-over-tcp-static）
sudo ./scripts/deploy.sh server --no-cgo --port 443 --sni www.microsoft.com
```

> **默认 IPv4 + IPv6 双栈、`share_port: true`（`:443`）与内置自动防火墙**：自 `v1.6.0` 起，服务端默认使用 `listen_addr: "[::]:443"` 并**默认开启 `share_port: true`**（`NFQUEUE --queue-bypass`，`queue=4430`），可直接与现有 Caddy / Nginx / Xray 共用 `443` 端口，减少暴露端口、隐蔽性更佳。浏览器、探测扫描及 Caddy 背后的 HTTPS / WebSocket / VMess 等未认证流量原样经过内核协议栈不受影响；显式设置 `share_port: false`（或 `--no-share-port`）可切回传统独占端口 raw 表防 `RST` 模式。内置自动防火墙默认开启（`--auto-firewall=true --firewall-backend=auto`，优先 `nftables`，自动回退 `iptables` + `ip6tables`）。

> **重要提示（建议显式配置 `kcp.max_bandwidth_mbps`）**：请在服务端与客户端配置中为每个节点显式设置真实端口上限 `kcp.max_bandwidth_mbps`（如 `200`、`300`、`1000`、`2500`，两端协商取 `min(服务端, 客户端)`）。未设置时 `auto_tune` 默认探测上限为 `min(2500, max(1000, 2 × bandwidth_mbps))`，在硬限速或浅队列优化线路上可能过度探测引发丢包。实测 `v1.5.5` 在 1G 高延迟（~166 ms）优化线路上的同时间窗 A/B 对比中，配合 `max_bandwidth_mbps`、`probe-accept` 余量保护与低丢包微突发平滑后，单线程（`1-stream`）从 `157.7` 提升至 **`413.2 Mbps`**，`4-stream` 从 `421.7` 提升至 **`499.4 Mbps`**，综合重传率由 `7.68%` 降至 **`2.42%`**；在重丢包跨国线路（`13%–29%` 丢包）上持续单线程仍达 **`170.4 Mbps`**。
>
> **`v1.6.0` 端口复用与稳定性优化**：
> - **默认开启 `share_port: true`（`:443`）**：已在 7 台生产节点（覆盖 `fastcgo`+`libpcap` 与 `CGO_ENABLED=0` 静态 `AF_PACKET`+`glibc 2.31`、NAT 私网网卡与纯 `nftables` 环境）与 Caddy `*:443` 实测共存 — **7/7** 通过 Caddy HTTPS（`200`）、`NFQUEUE drop=0`、`generate_204` 及 `30 MB` 单线程下载（`31.5–99.7 Mbps`）。
> - **稳定性修复（`auto-stripe` & `KFIN`）**：新增 `auto-stripe` 冷启动/突发保护（`rxLossSeeded` + `bulkRateStreak`）避免短请求误切多管道；新增 AEAD 认证优雅关闭通知（`KFIN`），服务端即时释放会话（未认证 `FIN`/`RST` 仍保持静默丢弃）。
>
> **`v1.5.6` 优化效果**：启用 **Type-II RS-HARQ** 增量冗余补包与交互 `<2 Mbps` `auto-stripe = 1` 后，确定性尾丢包仿真（`120ms RTT`）下 `p95` 从 `485ms` 降至 **`262ms`（`-46%`）**，`max` 从 `485ms` 降至 **`265ms`**，去重优化后补发包数 **`-57%`**。高丢包公网线路实测（`~129ms RTT`、`12%–36%` 丢包，对比 `v1.5.5`）：`1-RTT p95` `222ms → 140ms`（`-37%`），`TTFB p95` `498ms → 283ms`（`-43%`），`1 GiB` 单线程下载 `176.79s`（`48.6 Mbps`）→ **`152.10s`（`56.5 Mbps`，`+16.3%`）**，`TTFB` `262ms → 131ms`（`-50%`）。

### 2. 部署 Linux 客户端 / OpenClash 局域网网关

同样从 Releases 下载解压对应架构的 Linux 发布包后执行：

```bash
# 默认内置 --bandwidth 250（线速预算）、全自动 stripe_conns（1..3 按丢包/带宽动态优化）与动态多档 FEC（含本地按节点记忆，均无需手配）
# --server 支持 IPv4（203.0.113.10:40443）或方括号 IPv6（[2001:db8::10]:443）
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<服务端生成的PSK>" \
  --sni www.microsoft.com \
  --name jp \
  --vless-port 10811 \
  --clash-port 18080

# 后续增量追加新服务端（保留已有节点，自动顺延空闲 VLESS 端口，支持不同 PSK/SNI 与 IPv4/IPv6 混合）
sudo ./scripts/deploy.sh client --append \
  --server '[2001:db8::20]:40443' \
  --psk "<第二个服务端PSK>" \
  --name hk

# 独立带宽测速 / 查看状态 / 彻底卸载
./scripts/deploy.sh bench server
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

> **提示（多服务端 / 增量部署与纯本地代理）**：如需接入多个服务端，无需部署多个进程，直接反复执行 `deploy.sh client --append ...` 即可增量追加到 `/etc/kcp-over-tcp/client.yaml`（交互模式下检测到已有配置也会默认提示增量追加）；脚本会自动跳过已占用端口、支持按节点独立覆盖 `psk` / `tls.sni` / `cipher` / `kcp`（省略 `--psk` 时自动继承顶层 PSK），并在预校验通过后自动热重启服务、更新全部节点的防 `RST` 规则与 Clash 订阅汇总（也可手动编辑 `/etc/kcp-over-tcp/client.yaml`，完整示例见 [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml)）。如只需单节点本地 SOCKS5/HTTP 代理而不用 Clash，部署时传入 `--socks5-port 1080 --http-port 10821 --vless-port "" --clash-port ""` 即可。

### 3. Windows 桌面端一键部署（无 Linux / 无软路由）+ Clash 接入

从 **GitHub Releases** 下载 `kcp-over-tcp-windows-amd64.zip` 解压，直接双击 **`一键安装.bat`**（交互向导），或在解压目录中打开 PowerShell 直接执行单行命令（自动 UAC 提权并保留参数，支持 `-Hosts` 别名）：

```powershell
# 交互式安装向导（自动检查/引导安装 Npcap、注册开机后台任务、唤起 Clash 导入；已有配置时默认提示增量追加）
.\install-windows.ps1

# 非交互多节点一键安装 + 自动唤起 Clash Verge Rev / Mihomo Party 导入
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash

# 后续增量追加新节点（保留已有节点，自动顺延空闲 VLESS/HTTP 端口，支持不同 PSK/SNI 或 IPv6）
.\install-windows.ps1 -Append -ServerAddr "sg=[2001:db8::30]:40443" -PSK "<新服务端PSK>" -SNI "www.bing.com"

# 查看运行状态/日志 或 彻底卸载并清理防火墙规则
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

启动后自动提供本机订阅地址：`http://127.0.0.1:18080/clash.yaml`（独立订阅）、`/merge.yaml`（合并覆写）、`/proxies.yaml`（节点源）。

### 4. macOS 桌面端一键部署（Demo 版 — 尚未经真机实测）

> **Demo 说明**：macOS（`darwin/arm64` Apple Silicon 与 `darwin/amd64` Intel）当前为纯 Go 交叉编译 **Demo 版**（`CGO_ENABLED=0`，直连 `/dev/bpfN` + `pf` anchor），**尚未在物理 Mac 真机上完成联调验证**；仅支持客户端模式，需使用 `sudo` 获取 `/dev/bpf*` 与 `pfctl` 权限。

从 **GitHub Releases** 下载 `kcp-over-tcp-darwin-arm64-demo.tar.gz`（M 系列芯片）或 `kcp-over-tcp-darwin-amd64-demo.tar.gz`（Intel 芯片）并解压后运行：

```bash
# 一键注册 LaunchDaemon 开机自启 + 唤起 Clash Verge Rev / Mihomo Party 导入
sudo ./install-macos.sh --hosts "jp=203.0.113.10:40443,hk=203.0.113.20:40443" --psk "<服务端PSK>" --open-clash

# 查看状态与日志 / 彻底卸载并清理 com.apple/kcp-over-tcp pf 防火墙规则
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## 详细文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| **[性能基准测试与历史演进](docs/benchmarks.zh-CN.md)** | `kcp-over-tcp` 各版本 `0%–40%` 丢包扫频、无上限极限带宽、CPU/内存占用与 `20M–500M` 带宽缩放基线，附 `v1.3` 单核、现网 IPv4/IPv6 与零分配微基准 |
| **[系统架构、协议原理与源码编译](docs/architecture.zh-CN.md)** | 架构图、Fake-TCP / REALITY TLS 1.3 / Brutal / 自适应 FEC 技术细节及各平台从源码编译命令 |
| **[带宽参数推荐算法与调优指南](docs/bandwidth-tuning.zh-CN.md)** | `kcp.bandwidth_mbps` 换算公式、`scripts/bench-bandwidth.sh`（`server` / `probe` / `sweep`）用法及 20M 小带宽/按流量计费机器调优 |
| **[Clash / OpenClash 集成与防火墙](docs/clash-and-firewall.zh-CN.md)** | OpenClash / Mihomo 订阅与链式加速配置、Windows Clash 接入地址、以及 Linux/Windows 防内核 `RST` 规则 |

## 配置文件示例

- [configs/server.example.yaml](configs/server.example.yaml) — Linux 服务端配置（IPv4/IPv6 `listen_addr`、TLS 1.3 SNI 白名单、REALITY 回落、Brutal 与 `auto_fec`）
- [configs/client.example.yaml](configs/client.example.yaml) — 单节点 SOCKS5/HTTP 客户端配置（支持 IPv4 或 `[IPv6]:port`）
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — 多节点 VLESS 网关 + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows 桌面端多节点 VLESS + Clash Verge Rev / Mihomo Party
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS 桌面端（**Demo 版**，未在真机验证）多节点 VLESS + Clash Verge Rev / Mihomo Party

## 开源许可

本项目采用 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源许可协议 — 详见 [LICENSE](LICENSE)。
