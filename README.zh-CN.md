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
- **Brutal 线速平滑、自适应 FEC 与单流多管道条带化**：客户端全槽位共享按 IP 聚合 Brutal 令牌桶 + 纯 ACK 零延迟直通、交付率感知过载自保护、加密通道双向带宽自动协商、**自适应 FEC 校验包裁剪（`kcp.auto_fec` 默认开启，低丢包自动降档省满 30% 流量，100% 向后兼容旧版）**、`64 KiB` 对齐多管道条带化（`stripe_conns`），以及 **MPTCP 风格慢管道队头重投（`ctrlOpCaps`）**。
- **零内存分配多核热路径（`0 B/op, 0 allocs/op`）**：`fastcgo` 汇编 `libpcap` 调用（`3.22 ns/op`，较标准 CGO 提速 7.3×）配合无锁并发发包、纯 Go Linux `TPACKET_V3` 零拷贝接收环静态版、多核分片并行 AEAD 解密、已认证数据包快速解析、零 CGO 动态加载 Npcap `wpcap.dll` 的 Windows 单文件版，以及纯 Go macOS `/dev/bpf` + `pf` **Demo** 客户端（`CGO_ENABLED=0`，支持 Apple Silicon 与 Intel）。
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

## 单线程性能对比（`v1.3.0` 对比 `v1.2.3` 与直连 TCP+TLS）

在同一隔离客户端容器内针对完全相同的 6 台公网 VPS（均开启 Linux BBR / BBRv3，`FEC 10/3` + `auto_fec: true`，TLS 1.3 REALITY 伪装）执行晚高峰**纯单线程（`1-stream`）** 50 MiB HTTPS 下载实测：

| 匿名测试节点 | RTT / 丢包 | 直连 TCP+TLS | `kcp-over-tcp v1.2.3` | `kcp-over-tcp v1.3.0` | `v1.3.0` 对比直连 / `v1.2.3` |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **美国节点 A**（`1000M`，`stripe: 3`） | `~180ms` / `0%` | `9.79 MB/s` | `25.65 MB/s`（峰值 `27.53`） | **`23.17 MB/s`**（峰值 `24.53`） | **`2.4×`** 直连 |
| **日本节点 A**（`1000M`，`stripe: 3`） | `~162–197ms` / `13–40%` | `0.17 MB/s` | `11.62 MB/s`（峰值 `13.87`） | **`13.29 MB/s`**（峰值 **`14.60`**） | **`79.3×`** 直连 / **`+14.4%`** |
| **日本节点 B**（`1000M`，`stripe: 3`） | `~80–83ms` / `20%` | `0.23 MB/s` | `10.67 MB/s`（峰值 `10.94`） | **`10.45 MB/s`**（峰值 `10.65`） | **`45.9×`** 直连 |
| **香港节点 A**（`312M` 上行，`stripe: 3`） | `~36–41ms` / TCP 限速 | `0.06 MB/s` | `5.62 MB/s`（峰值 `8.01`） | **`12.53 MB/s`**（峰值 **`12.64`**） | **`203.8×`** 直连 / **`+123.0%`** |
| **香港节点 B**（`287M` 上行，`stripe: 3`） | `~24–33ms` / TCP 限速 | `0.19 MB/s` | `9.48 MB/s`（峰值 `9.61`） | **`6.87 MB/s`**（峰值 `7.25`） | **`36.8×`** 直连 |
| **香港节点 C**（`200M`，`stripe: 1`） | `~39–48ms` / `7–27%` | `0.37 MB/s` | `12.12 MB/s`（峰值 `12.83`） | **`13.80 MB/s`**（峰值 **`14.27`**） | **`36.9×`** 直连 / **`+13.9%`** |

在同机同条件 `netns` 受控 A/B 对比中（`stripe: 3`、`FEC 10/3`、TLS 1.3 + `aes-256-gcm`），**`v1.3.0`** 在 `80ms RTT / 双向 15% 丢包` 下将 `fastcgo` 单线程均速提升 **`+28.0%`**（`27.09 → 34.68 MB/s`，峰值 `38.38 MB/s`）；在 `160ms RTT / 双向 15% 丢包`（`600M`，`8192` 窗口）下，`static TPACKET_V3` 与 `fastcgo` 分别提升 **`+14.4%`** 与 **`+8.5%`**。完整实测与微基准数据见 **[docs/benchmarks.zh-CN.md](docs/benchmarks.zh-CN.md)**。

---

## `v1.3.2` 单线程性能（以直连 TCP+TLS 为参照）

`v1.3.2` 新增 **BBR/Brutal 混合自动调速**（`kcp.auto_tune`，`brutal` 模式默认开启）、面向高 BDP 链路的严格 FIFO RX 路径与 16 MB 环形缓冲、RTT 感知的 KCP `interval` / 窗口自适应、KCP 准入桶与线速 pacer 对齐、限速拐点（policer knee）检测与单调回退，以及防止真实丢包后立即把冗余归零的自适应 FEC 下限；与 `v1.3.0` / `v1.3.1` 对端线格式完全兼容。

纯 **`1-stream`**、`256 MiB` 单次下载、服务端绑定 1 vCPU：

| 场景 | 直连 TCP+TLS | `kcp-over-tcp v1.3.2` |
| :--- | ---: | ---: |
| `netns`，`180ms RTT / 0% 丢包 / 1 Gbps`（`600M->1000M`、`stripe: 1`、`FEC 10/3`） | `73.2 MB/s`（BBR） | **均值 `46.9 MB/s`**（峰值 `51.8`） |
| 现网美国 VPS（`~178ms RTT`、`600M`、`stripe: 3`） | `48.0–51.6 MB/s` | **`35.2–40.3 MB/s`** |

在丢包链路（`netns` `160ms RTT / 双向 15% 丢包`）下，`v1.3.2` 保持 `v1.3.0` 级别吞吐（均值约 `20–25 MB/s`）。

---

## 详细文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| **[性能基准测试（`v1.3.0` 对比 `v1.2.3`）](docs/benchmarks.zh-CN.md)** | 公网晚高峰与受控 `netns` 单线程（1-Stream）`v1.3.0` vs `v1.2.3` vs 直连对比、自适应 FEC 省流与微基准数据 |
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
