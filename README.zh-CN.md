<div align="center">

# kcp-over-tcp

**高性能 IPv4/IPv6 KCP-over-FakeTCP 代理：可选 TLS 1.3 伪装、`:443` 端口复用、自适应 FEC 与 Clash 接入**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#快速开始)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.zh-CN.md)

[English](README.md) | **简体中文**

</div>

---

`kcp-over-tcp` 将 **KCP** 封装在 **有状态 Fake-TCP** 传输层中，在高丢包或 UDP 限速网络下规避 TCP-over-TCP 熔断与内核 `RST` 干扰，适合作为跨网络低延迟代理与 Clash 网关。

> [!IMPORTANT]
> **重大协议变更（`v2.0.0`）**：从 `v2.0.0` 开始已**彻底移除 `v1.x` 协议兼容路径**。**`v2.0.0` 服务端不支持任何旧版本（`v1.x`）客户端连接**（反之亦然），客户端与服务端必须同步升级至 `v2.0.0+`。

## 核心特性

- **IPv4 / IPv6 Fake-TCP 传输、后量子 TLS 1.3 与 `StreamFEC`（`v2.0.0`）**：基于 KCP + 滑动窗口 **Extended Cauchy + 滚动 XOR `StreamFEC`**（多指令集 `GFNI` / `AVX2` / `SSSE3` / `NEON+EOR3` / `Scalar` 内核含 1-to-4 融合 Cauchy、跨突发尾校验、32768-bit 零分配 `segmentHeap` 位图与旧版 RS + Type-II HARQ 自动回退）、256-bit `VAES+VPCLMULQDQ` AES-GCM 与批量 HP、AVX2 `TCPChecksum`、64 KiB RX GRO 拆帧、严格 FIFO `rxInFlight` 多核解密、RFC 8382 OWD 共享瓶颈检测、主动非阻塞 `auto-stripe` 预拨号、LAS 短流切块 / `≤4 KiB` 首包双发、空闲静默五元组轮换、统一 `4%` 纯 XOR 保护下限、上下行双向大流量 Express 快车道隔离、非对称上下行带宽上限（`max_down_bandwidth_mbps` / `max_up_bandwidth_mbps` 及硬限速器退避/防 FEC 死循环保护），以及深度 DPI 伪装加固（混合 **X25519MLKEM768** 后量子 TLS 1.3 握手、大包虚拟多段 TLS 1.3 与小包多记录合并、保 GRO 的虚拟记录感知 `PSH` 标志、RFC 2018 2-block 去重 SACK + 防 Ghost ACK 跟踪、周期 0B 纯 TCP ACK、平滑 OS TCP Window、按需 RFC 7323 Timestamps、双向 `24B` `close_notify` + 四次挥手 FIN、以及经 cookie 校验的安全 `SOCK_DESTROY`）。
- **可选 TLS 1.3 伪装与探测回落**：支持 `chrome`/`firefox`/`safari`（对齐 Chrome 155 / Firefox 148 / Safari 26.3 后量子 `X25519MLKEM768`）浏览器指纹、真站 `ServerHello` 采样与主动探测回落；`v2.0+` 服务端支持按握手首包自动识别 TLS 1.3 伪装与原生加密帧（含 `share_port` `NFQUEUE`），客户端通过 `tls.enabled` 选择（设为 `false` 发送原生加密帧并节省 4 字节记录开销）。**不支持旧版本（`v1.x`）客户端**。
- **`:443` 端口复用、单进程多端口与多网卡出口绑定**：Linux 服务端默认开启 `share_port: true`，可与同端口 Caddy / Nginx / Xray 共存——`nftables` 后端启用内核态 `hijack_v4` / `hijack_v6` 动态超时集合（`5m` 自动续期、客户端 `SYN` 复用端口时自动清理陈旧项、消除 `conntrack` 过期导致的 `NFQUEUE` 泛洪），并内置面向低版本 Linux 内核（`< 5.3`）的三级自动回退（`nftables` 动态集合 → 旧版纯 `ct mark` `nftables` → `iptables`）。支持通过 `listen_ports` 单进程监听多个端口，并通过 `outbound_interface` 在多网卡服务器上将出口 TCP/UDP、探测回落、TLS 指纹采样与 DNS 查询绑定到指定出网网卡。
- **域名节点与跨平台客户端**：客户端支持域名（省略端口默认 `:443`）与定时 DNS 更新，支持 Linux、Windows 与 macOS（Demo）。
- **多协议入站与 Clash 集成**：内置 VLESS、HTTP、SOCKS5、TCP 转发及 Clash 订阅（`/clash.yaml`、`/merge.yaml`、`/proxies.yaml`）。

---

## 快速开始

从 **[GitHub Releases](https://github.com/filefox/kcp-over-tcp/releases/latest)** 下载预编译包（源码编译见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#从源码编译)）。

### 1. Linux 服务端

```bash
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 默认监听 [::]:443 并开启 share_port: true（与 Caddy/Nginx/Xray 共存）
# 加上 --listen-ports 40443 可同步开启额外端口供客户端多端口 ECMP 自动寻优
sudo ./scripts/deploy.sh server --port 443 --listen-ports 40443 --sni www.microsoft.com

# 可选参数：
#   --listen-ports <ports>  额外监听端口/范围（逗号分隔，如 40443 或 40443-40445；空闲端口自动独占 RST-drop）
#   --auto-bandwidth     自动测速并写入 bandwidth_mbps / burst
#   --interface <nic>    显式指定 Fake-TCP 收发的二层以太网网卡
#   --outbound-interface <nic>  多网卡服务器上指定出口绑定网卡（TCP/UDP、探测回落、TLS 采样与 DNS）
#   --no-share-port      关闭端口复用，独占端口运行
#   --no-cgo             使用纯 Go 静态版（适用于 glibc < 2.32 / Alpine）
```

### 2. Linux 客户端 / OpenClash 网关

```bash
# 支持域名（默认 :443）、域名:端口、IPv4:端口 或 [IPv6]:端口
# 可选 --server-ports 启用多端口 ECMP 自动寻优（与主端口协同探测）
sudo ./scripts/deploy.sh client \
  --server node.example.com \
  --server-ports 40443 \
  --psk "<服务端PSK>" \
  --sni www.microsoft.com \
  --name jp \
  --vless-port 10811 \
  --clash-port 18080

# 追加更多节点到同一进程（默认继承顶层 server_ports，也可传 --server-ports 单独覆写）
sudo ./scripts/deploy.sh client --append --server '[2001:db8::20]:443' --server-ports 40443 --psk "<第二个PSK>" --name hk

# 状态与卸载
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

仅需本地 SOCKS5/HTTP 代理（不用 Clash）时，传 `--socks5-port 1080 --http-port 10821 --vless-port "" --clash-port ""`。

### 3. Windows 客户端 + Clash

解压 `kcp-over-tcp-windows-amd64.zip`，双击 **`一键安装.bat`** 或在 PowerShell 执行：

```powershell
.\install-windows.ps1 -ServerAddr "jp=jp.example.com,hk=203.0.113.20:443" -ServerPorts "40443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash
.\install-windows.ps1 -Append -ServerAddr "sg=[2001:db8::30]:443" -ServerPorts "40443" -PSK "<第二个PSK>"
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

本机订阅地址：`http://127.0.0.1:18080/clash.yaml`、`/merge.yaml`、`/proxies.yaml`。

### 4. macOS 客户端（Demo 版，未经真机实测）

解压 `kcp-over-tcp-darwin-arm64-demo.tar.gz`（或 `amd64`），仅支持客户端，需 `sudo`：

```bash
sudo ./install-macos.sh --hosts "jp=jp.example.com,hk=203.0.113.20:443" --server-ports "40443" --psk "<服务端PSK>" --open-clash
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## 配置参数指引

### 基础与网络

| 参数 | 适用端 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `mode` | 双端 | — | 必填：`server` 或 `client` |
| `psk` | 双端 | — | 必填：预共享密钥，服务端与客户端必须一致 |
| `cipher` | 双端 | `auto` | AEAD 加密算法：`auto`、`aes-128-gcm`、`aes-256-gcm`、`chacha20-poly1305` |
| `listen_addr` | 服务端 | `[::]:443` | 主监听地址与端口（如 `[::]:443`、`0.0.0.0:443`） |
| `listen_ports` | 服务端 | 空 | 可选额外监听端口列表（如 `[40443]`），单进程监听多端口 |
| `share_port` / `share_queue_num` | 服务端 | `true` / `4430` | Linux 端口复用与 `NFQUEUE` 队列号（`nftables` 启用内核态 `hijack_v4`/`hijack_v6` 动态集合，低版本内核 `< 5.3` 自动回退旧版 `nftables`/`iptables`）；设为 `false` 使用独占端口 |
| `server_addr` | 客户端 | — | 服务端地址：支持纯域名/裸 IP（默认 `:443`）、`域名:端口`、`IPv4:端口`、`[IPv6]:端口` |
| `dns_refresh_interval` | 客户端 | `60s` | 域名节点的定时 DNS 探测间隔（字面量 IP 不启动探测） |
| `interface` / `local_ip` / `gateway_mac` | 双端 | 空 | 留空自动发现网卡、本机 IP 与网关 MAC |
| `outbound_interface` | 服务端 | 空 | 可选：在多网卡服务器上将出口 TCP/UDP、探测回落与 TLS 指纹采样绑定至指定出网网卡（如 `eth1`、`wg0`） |
| `verify_checksum` | 双端 | `true` | 是否校验入站 IP/TCP 校验和（仅排查网卡卸载异常时设为 `false`） |
| `keepalive_interval` / `session_timeout` | 双端 | `20s` / `90s` | NAT 保活间隔与空闲会话超时 |
| `conn_num` / `stripe_conns` | 客户端 | `1` / `auto` | 连接池数量与条带并发管道数；`stripe_conns` 可设 `auto`、`1`（固定单管道）或 `2–8`（固定并发） |

### TLS 1.3 伪装（`tls.*`）

| 参数 | 适用端 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `tls.enabled` | 双端 | 示例与脚本为 `true`（YAML 省略时为 `false`） | **设为 `false` 可关闭 TLS 1.3 伪装**，直接发送原生 Fake-TCP 加密帧并减少 4 字节记录开销；`v2.0.0+` 服务端按握手自动识别 TLS 1.3 与原生帧（仅控制独占端口主动探测回落行为时才需同步设置服务端） |
| `tls.sni` | 客户端 | `www.microsoft.com` | TLS `ClientHello` 中的 SNI 域名 |
| `tls.server_names` | 服务端 | 空 | 允许的 SNI 白名单，留空则允许任意合法 SNI |
| `tls.fallback_addr` | 服务端 | 空 | 主动探测回落目标；留空默认 `server_names[0]:443`，设为 `"none"` 关闭回落 |
| `tls.fingerprint` | 客户端 | `chrome` | 浏览器指纹预设：`chrome`（Chrome 155）、`firefox`（Firefox 148）、`safari`（Safari 26.3） |
| `tls.alpn` | 客户端 | `["h2", "http/1.1"]` | TLS ALPN 列表 |

关闭 TLS 1.3 伪装（`v2.0.0+` 服务端自动识别；如需关闭独占端口探测回落可同步设置服务端）：

```yaml
tls:
  enabled: false
```

### KCP、带宽与 FEC（`kcp.*`）

| 参数 | 适用端 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `kcp.mode` | 双端 | `fast2`（推荐 `brutal`） | 拥塞控制模式：`brutal`、`fast3`、`fast2`、`fast`、`normal` |
| `kcp.bandwidth_mbps` | 双端 | `0` | 初始目标线速（Mbps）；`0` 表示不启用线速平滑 |
| `kcp.max_bandwidth_mbps` | 双端 | 未设置 | 探测上限（Mbps）；客户端顶层值作为本地环境上限对各节点取 `min(全局, 节点)`，并与服务端协商 `min(服务端, 客户端)` |
| `kcp.max_down_bandwidth_mbps` / `kcp.max_up_bandwidth_mbps` | 双端 | 未设置 | 可选非对称下行/上行探测上限（Mbps），各自受 `max_bandwidth_mbps` 钳制并分方向与对端协商 |
| `kcp.auto_tune` | 双端 | `brutal` 下为 `true` | 设为 `false` 时固定按 `bandwidth_mbps` 发送，不再动态探测调整 |
| `kcp.mtu` | 双端 | `1350` | KCP MTU 字节数（须满足 1500B 以太网帧及 IPv4/IPv6/TLS/FEC 开销限制） |
| `kcp.sndwnd` / `kcp.rcvwnd` | 双端 | `brutal` 为 `4096` 或 `8192`（其他 `2048`） | KCP 发送与接收窗口大小 |
| `kcp.data_shards` / `kcp.parity_shards` | 双端 | 示例为 `10` / `3` | 基础 FEC 数据/校验分片数；两者均设为 `0` 可关闭 FEC |
| `kcp.auto_fec` | 双端 | 开启 FEC 时为 `true` | 设为 `false` 后固定按 `data_shards` / `parity_shards` 比例发送 |
| `kcp.fec_memory_path` | 客户端 | 自动路径 | FEC 与速率历史记忆文件路径；设为 `"none"` 关闭持久化 |
| `kcp.brutal_burst_kb` / `kcp.brutal_max_loss` | 双端 | `48` / `0.50` | Brutal 令牌桶突发上限（KB）与丢包补偿上限 |

### 客户端入站与多节点

| 参数 | 说明 |
| :--- | :--- |
| `socks5` | `listen`、`username`、`password`；单节点且未配置其他入站时默认监听 `127.0.0.1:1080` |
| `http` | `listen`、`username`、`password`；本地 HTTP/HTTPS（`CONNECT`）代理入站 |
| `vless` | `listen`、`uuid`；本地 VLESS 入站（常用于对接 Clash / OpenClash） |
| `forward` | `listen`、`target`；本地 TCP 端口转发 |
| `clash_provider` | `listen`、`public_host`；提供 `/clash.yaml`、`/merge.yaml`、`/proxies.yaml` 订阅服务 |
| `endpoints[]` | 多节点列表；每项可单独覆写 `server_addr`、`server_ports`、`psk`、`cipher`、`tls`、`kcp`、`stripe_conns` 及入站配置，未填字段继承顶层 |
| `server_ports` | 可选客户端附加服务端端口/范围（如 `["40443"]` 或 `["40443-40450"]`），配合 `server_addr` 做多端口质量探测与 ECMP 优路收敛 |

### 配置示例

- [configs/server.example.yaml](configs/server.example.yaml) — Linux 服务端（`share_port: true`、`[::]:443`、TLS 1.3、Brutal、`auto_fec`）
- [configs/client.example.yaml](configs/client.example.yaml) — 单节点 SOCKS5/HTTP 客户端
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — 多节点 VLESS 网关 + OpenClash
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows 桌面端 + Clash
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS 桌面端（Demo）+ Clash

---

## 参考的开源协议与算法

`kcp-over-tcp` 在传输、纠错、拥塞控制与伪装各层吸收并改进了以下开源协议、项目与 RFC（完整模块映射见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#参考的开源协议与研究)）：

- **传输与封装**：[KCP](https://github.com/xtaci/kcp-go)（`third_party/kcp-go`）、[smux](https://github.com/xtaci/smux)、[Hysteria Brutal](https://v2.hysteria.network/)、RFC 1982（序列号回绕）、RFC 1071（增量校验和）、RFC 6479（滑动窗口防重放）。
- **前向纠错（FEC）**：**Tetrys（RFC 9407）**（在线滑窗编码）、**[Tsubasa](https://github.com/AFK-in-RL/tsubasa)**（仅思路参考，无代码关联：滚动 XOR/Cauchy、低 CPU 自适应定容与多端口/分路质量选路思想）、**WebRTC FlexFEC/ULPFEC** 与 **Tambur（NSDI '23）**（置信度冗余求解与突发感知）、[`klauspost/reedsolomon`](https://github.com/klauspost/reedsolomon)（旧版块 RS 与 GF(2⁸) SIMD）、Type-II HARQ。
- **多路调度与选路**：**MPTCP（RFC 8684）**、**ECF（CoNEXT '17）**（按单管预测完成时间调度）、**BLEST（IFIP Networking '16）**（异构 RTT 跨管队头阻塞规避）、**Happy Eyeballs v2（RFC 8305）**（多端口质量探测与劣化槽位无缝轮换）、**RFC 9293**（异常断流立即中止 vs 正常半关闭分离）。
- **丢包检测、拥塞控制与 MTU**：**TCP RACK-TLP（RFC 8985）**（自适应乱序等待窗口）、**QUIC 丢包恢复（RFC 9002）** 与 **DPLPMTUD（RFC 8899）**（黑洞 MTU 降钳）、**BBRv2/v3** 与 **Careful Resume**、**PCC Vivace（NSDI '18）**、**WebRTC GCC**（Trendline 斜率与 OWD 排队滤波）、**LEDBAT++（RFC 6817）**（单向时延基线）。
- **伪装与入站协议**：**uTLS / Xray-core**（后量子 TLS 1.3 `X25519MLKEM768` 浏览器指纹与 RFC 8446 4-record ServerHello）、**RFC 2018 / RFC 7323**（2-block SACK 与按需 TCP Timestamps）、**VLESS**、SOCKS5（RFC 1928）、HTTP `CONNECT`。

---

## 文档导航

| 文档 | 内容 |
| :--- | :--- |
| **[性能基准测试](docs/benchmarks.zh-CN.md)** | 丢包扫频、极限带宽、冷/热/等待 30s 生命周期、CPU/内存与公网实测 |
| **[系统架构与源码编译](docs/architecture.zh-CN.md)** | 协议架构、核心实现细节与各平台编译指南 |
| **[带宽调优与自适应指南](docs/bandwidth-tuning.zh-CN.md)** | `bandwidth_mbps` / `max_bandwidth_mbps` 调优、`auto_tune` 与 `bench-bandwidth.sh` |
| **[Clash 集成与防火墙](docs/clash-and-firewall.zh-CN.md)** | OpenClash / Mihomo 接入与防内核 `RST` 规则 |

## 开源许可

**AGPL-3.0** — 详见 [LICENSE](LICENSE)。
