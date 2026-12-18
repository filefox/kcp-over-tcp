<div align="center">

# kcp-over-tcp

**高性能 KCP-over-FakeTCP 代理：Xray REALITY 风格 TLS 1.3 伪装、自适应 FEC、零分配管线与全平台 Clash 接入**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#快速开始一键部署)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.zh-CN.md)

[English](README.md) | **简体中文**

</div>

---

`kcp-over-tcp` 将 **KCP**（快速 ARQ + 自适应 Reed-Solomon FEC）封装在**有状态伪造 TCP（Fake-TCP）**传输层中，并结合 **Xray REALITY 风格 TLS 1.3 伪装**，在高丢包跨国宽带与 UDP 限速/QoS 网络环境下实现低延迟、高单线程吞吐代理，彻底规避 TCP-over-TCP 熔断与内核 `RST` 风暴。

## 核心特性

- **有状态 Fake-TCP 与 L3/L4 协议头拟真**：完整模拟 TCP 三次握手（`SYN`/`SYN-ACK`/`ACK`）、RFC 1982 序列号推进、动态 `PSH` 与接收窗口、随机化 `IP ID`、抖动 NAT 保活及优雅 `FIN|ACK` 挥手，穿透运营商 UDP QoS 且无 Fake-TCP 层重传与队头阻塞。
- **Xray REALITY 风格 TLS 1.3 深度伪装与主动探测回落**：Chrome 125+ `ClientHello` 指纹（1-RTT X25519 + PSK 鉴权）、~3–4 KB 多段真实体量 `ServerHello`、虚拟多段 `17 03 03` 分帧、8128 包防重放窗口，以及主动探测真实站点透明回落（`tls.fallback_addr`，对外返回真站 X.509 证书链与 HTTP/2，合法流量 0 开销）。
- **Brutal 线速平滑、自适应 FEC 与单流多管道条带化**：客户端全槽位共享按 IP 聚合 Brutal 令牌桶 + 纯 ACK 零延迟直通、交付率感知过载自保护、加密通道双向带宽自动协商、**零空算自适应 FEC（`kcp.auto_fec` 默认开启，低丢包降至 0% 时直接下沉跳过 Reed-Solomon 编码省算力与流量，空闲 12s 自动恢复满额 30% 抗丢包保护）**、`64 KiB` 对齐多管道条带化（`stripe_conns`），以及 **MPTCP 风格慢管道队头重投（`ctrlOpCaps`）**。
- **低 CPU、低内存零分配热路径（`0 B/op, 0 allocs/op`）**：定制优化 `kcp-go`（`O(1)` `parse_ack`、`O(K+N)` 批量 `parse_fastack_batch`、`IKCP_FLUSH_NEW` 队尾快发与 8 槽位零 map `fecDecoder`）；Linux `SYS_SENDMMSG` 批量发包 + `PACKET_QDISC_BYPASS`；64-bit 硬件进位链校验和（提速 3.3×）；新增 `aes-128-gcm`（10 轮 AES-NI + AES-128 Header Protection）与批量封包、原地 AEAD 解密、RX 无锁热路径；多端点网关按网卡共享单 `RawLink` + `ClientMux`（常驻内存 **-67%**）+ 小内存主机自适应 `GOMEMLIMIT`；`fastcgo` 汇编调用（`3.17 ns/op`，较标准 CGO 提速 8.1×）、纯 Go `TPACKET_V3` 静态版、零 CGO Windows Npcap 单文件版，以及纯 Go macOS `/dev/bpf` + `pf` **Demo** 客户端。
- **原生 VLESS / HTTP / SOCKS5 / Clash 生态集成**：单进程多节点汇聚，支持为每个节点独立暴露 VLESS、本地 HTTP/HTTPS（`CONNECT`）、SOCKS5 与 TCP 转发端口，并内置 `/clash.yaml`、`/merge.yaml`、`/proxies.yaml` 订阅接口，无缝对接 OpenClash、Clash Verge Rev 与 Mihomo Party。

---

## 快速开始（一键部署）

> **获取方式**：请从 **GitHub Releases** 下载对应平台的预编译发布包（无需安装 Go 编译环境，包内已包含预编译二进制、`scripts/deploy.sh` 与 `scripts/bench-bandwidth.sh`；如需自行编译请见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md#从源码编译)）。

### 1. 部署 Linux 服务端

> **提示**：`deploy.sh` 会自动识别解压目录中的预编译二进制并内置省流带宽测试（≤60M 小口仅耗 ~3 MiB，>60M 大口 ~43 MiB）。未传 `--bandwidth` 时交互提示 `[y/N]` 是否自动测速（回车默认跳过、零测试流量使用 `250 Mbps`），也可加 `--auto-bandwidth` 直接自动测速配参。

```bash
# 1) 从 GitHub Releases 拉取最新版发布包（x86_64；ARM64 请替换为 kcp-over-tcp-linux-arm64.tar.gz）
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) 一键部署服务端（自动使用包内 kcp-over-tcp-fastcgo，交互提示是否测速，回车跳过）
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3

# 可选：自动轻量测速并按稳态结果配参（波动过大时支持 --bench-detailed）
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3 --auto-bandwidth

# 可选：老系统（glibc < 2.32）/ 小内存 / Alpine 使用零依赖纯 Go 静态版（自动选 kcp-over-tcp-static）
sudo ./scripts/deploy.sh server --no-cgo --port 40443 --sni www.microsoft.com --fec 10/3
```

### 2. 部署 Linux 客户端 / OpenClash 局域网网关

同样从 Releases 下载解压对应架构的 Linux 发布包后执行：

```bash
# 默认内置 --bandwidth 250 与 --stripe 3（均非必填，服务端与客户端自动协商上限）
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<服务端生成的PSK>" \
  --sni www.microsoft.com \
  --fec 10/3 \
  --vless-port 10811 \
  --clash-port 18080

# 独立带宽测速 / 查看状态 / 彻底卸载
./scripts/deploy.sh bench server --fec 10/3
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

### 3. Windows 桌面端一键部署（无 Linux / 无软路由）+ Clash 接入

从 **GitHub Releases** 下载 `kcp-over-tcp-windows-amd64.zip` 解压，直接双击 **`一键安装.bat`**（交互向导），或在解压目录中打开 PowerShell 直接执行单行命令（自动 UAC 提权并保留参数，支持 `-Hosts` 别名）：

```powershell
# 交互式安装向导（自动检查/引导安装 Npcap、注册开机后台任务、唤起 Clash 导入）
.\install-windows.ps1

# 非交互多节点一键安装 + 自动唤起 Clash Verge Rev / Mihomo Party 导入
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash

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

## `v1.4.0` 单线程性能与 CPU / 内存对比（`v1.4.0` vs `v1.3.2` vs 直连 TCP+TLS）

`v1.4.0` 重点针对 **1–2 核弱性能 VPS 与小内存软路由网关** 进行深度性能优化：彻底消除高窗口/丢包场景下 KCP 的 `O(N²)` 扫描（`O(1)` `parse_ack` + `O(K+N)` `parse_fastack_batch` + `IKCP_FLUSH_NEW`），下沉 `auto_fec` 至 `fecEncoder` 实现 0% 冗余零空算、将 `fecDecoder` 改为 8 槽位固定环形数组，打通全链路 Linux `SYS_SENDMMSG` 批量发包 + `PACKET_QDISC_BYPASS` + `WriteBatch` 零堆逃逸，新增 `aes-128-gcm`（含 AES-128 Header Protection）、原地 AEAD 解密、RX 无锁热路径、64-bit 校验和（提速 3.3×），并实现客户端多节点按网卡共享单 `RawLink` + `ClientMux`（常驻内存直降 **-67%**）。

### 受控 `netns` 同机 A/B 对比（`v1.4.0` vs `v1.3.2` vs 直连 TCP+TLS，单线程 `1-stream`，服务端固定 `GOMAXPROCS=1`）

同一台 `x86_64` 主机背靠背实测，开启 TLS 1.3 伪装、`FEC 10/3` + `auto_fec: true`、`auto_tune: true`：

| 场景（单线程 `1-stream`，服务端 1 核） | 直连 TCP+TLS | `v1.3.2`（`aes-256`） | `v1.4.0`（`aes-128`） | `v1.4.0` 对比 `v1.3.2` |
| :--- | ---: | ---: | ---: | :---: |
| **`40ms` / `0%` 丢包 / `1000M`**（`stripe: 3`） | `86.85 MB/s` | `70.61 MB/s`（CPU `42.6%`） | **`121.53 MB/s`**（CPU `47.5%`） | **吞吐 `+72.1%`**，**每 GB CPU `-35%`** |
| **`40ms` / `10%` 丢包 / `600M`**（`stripe: 3`） | `0.10 MB/s` | `68.18 MB/s`（CPU `60.7%`） | **`73.13 MB/s`**（CPU **`33.4%`**） | **吞吐 `+7.3%`**，**总 CPU `-45.0%`**（`usr -55.6%`） |
| **`160ms` / 双向 `15%` 丢包 / `600M`**（`stripe: 3`） | `0.01 MB/s` | `20.04 MB/s`（CPU `31.0%`） | **`24.96 MB/s`**（CPU **`14.4%`**） | **吞吐 `+24.5%`**，**总 CPU `-53.5%`**（`usr -65.3%`） |
| **`180ms` / `0%` 丢包 / `600M→1000M`**（256 MiB，`stripe: 1`） | `17.45 MB/s` | `29.32 MB/s`（CPU `42.0%`） | **`33.87 MB/s`**（CPU **`10.0%`**） | **吞吐 `+15.5%`**，**总 CPU `-76.2%`**（`usr -86.4%`） |

### 现网 7 节点公网单线程实测（`1-stream`，32 MiB HTTPS，`aes-128-gcm`）

| 匿名节点（单线程 `1-stream`，32 MiB） | 直连 TCP+TLS | `kcp-over-tcp v1.4.0`（CF / 欧洲源） | 现网 CPU / 内存对比 `v1.3.2` |
| :--- | :---: | :---: | :--- |
| **美国节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`28.72`** / **`7.00 MB/s`**（`22×` / `407×`） | — |
| **香港节点 C**（`200M`，2 vCPU，`stripe: 1`） | `1.30` / `0.02 MB/s` | **`17.36`** / **`5.25 MB/s`**（`13×` / `306×`） | — |
| **香港节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`15.65`** / **`7.43 MB/s`**（`12×` / `432×`） | 服务端峰值 CPU **`51.9% → 35.9%`**（**`-31%`**；均 `usr 7.1%`） |
| **日本节点 B**（`1000M`，2 vCPU，10% 丢包，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`11.24`** / **`7.11 MB/s`**（`9×` / `414×`） | 服务端峰值 CPU **`79.9% → 31.9%`**（**`-60%`**；`usr -72%`，RSS `-21%`） |
| **日本节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`9.82`** / **`3.45 MB/s`**（`8×` / `201×`） | — |
| **香港节点 B**（`250M`，2 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`8.03`** / **`3.66 MB/s`**（`6×` / `213×`） | — |
| **美国节点 B**（`200M`，1 vCPU，`static`，`stripe: 1`） | `1.30` / `0.02 MB/s` | **`6.78`** / **`6.24 MB/s`**（`5×` / `363×`） | 7 节点客户端网关常驻 RSS **`304.4 → 100.9 MiB`**（**`-67%`**） |

完整 A/B 对比（含 `static` vs `fastcgo`、微基准与历史版本数据）详见 **[docs/benchmarks.zh-CN.md](docs/benchmarks.zh-CN.md)**。

---

## 详细文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| **[性能基准测试（`v1.4.0` 对比 `v1.3.2` 与直连）](docs/benchmarks.zh-CN.md)** | `netns` 同机 A/B 与 7 节点公网单线程实测、弱核 CPU/内存降幅、自适应 FEC 抗丢包恢复与微基准数据 |
| **[系统架构、协议原理与源码编译](docs/architecture.zh-CN.md)** | 架构图、Fake-TCP / REALITY TLS 1.3 / Brutal / 自适应 FEC 技术细节及各平台从源码编译命令 |
| **[带宽参数推荐算法与调优指南](docs/bandwidth-tuning.zh-CN.md)** | `kcp.bandwidth_mbps` 换算公式、`scripts/bench-bandwidth.sh`（`server` / `probe` / `sweep`）用法及 20M 小带宽/按流量计费机器调优 |
| **[Clash / OpenClash 集成与防火墙](docs/clash-and-firewall.zh-CN.md)** | OpenClash / Mihomo 订阅与链式加速配置、Windows Clash 接入地址、以及 Linux/Windows 防内核 `RST` 规则 |

## 配置文件示例

- [configs/server.example.yaml](configs/server.example.yaml) — Linux 服务端配置（TLS 1.3 SNI 白名单、REALITY 回落、Brutal 与 `auto_fec`）
- [configs/client.example.yaml](configs/client.example.yaml) — 单节点 SOCKS5 客户端配置
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — 多节点 VLESS 网关 + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows 桌面端多节点 VLESS + Clash Verge Rev / Mihomo Party
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS 桌面端（**Demo 版**，未在真机验证）多节点 VLESS + Clash Verge Rev / Mihomo Party

## 开源许可

本项目采用 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源许可协议 — 详见 [LICENSE](LICENSE)。
