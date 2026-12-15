<div align="center">

# kcp-over-tcp

**高性能 KCP-over-FakeTCP 代理：Xray 风格 TLS 1.3 伪装、零分配发包管线、`fastcgo` 汇编调用与全平台 Clash 接入**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)](#从源码编译)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20SOCKS5%20%7C%20Forward-success)](#openclash--mihomo-集成)

[English](README.md) | **简体中文**

</div>

---

`kcp-over-tcp` 将 **KCP**（快速 ARQ + 可选 Reed-Solomon FEC 纠错）封装在**有状态伪造 TCP（Fake-TCP）**传输层中，并结合 **Xray REALITY 风格的 TLS 1.3 伪装**，在高丢包跨国宽带与 UDP 限速/QoS 网络环境下实现低延迟、高吞吐代理，彻底规避 TCP-over-TCP 熔断与内核 `RST` 风暴。

## 核心特性

- **有状态 Fake-TCP 与 L3/L4 协议头拟真**：完整模拟标准 TCP 三次握手（`SYN` / `SYN-ACK` / `ACK`，携带 `MSS=1460`、`SACKPerm`、`Window Scale=7`），采用 RFC 1982 序列号回绕推进 `seq`/`ack`，支持动态 `PSH` 标志（满载突发流仅打纯 `ACK`）、自然波动 TCP 接收窗口、随机化 `IP ID` 初值、随机抖动 NAT 保活（`0.75×–1.50×`）及优雅 `FIN|ACK` 挥手，且不在 Fake-TCP 层引入冗余重传或队头阻塞。
- **Xray REALITY 风格 TLS 1.3 深度伪装**：
  - **现代浏览器 1-RTT 握手与真实证书链体量**：构造可被 Go 标准库 `crypto/tls` 解析的现代 Chrome 125+ / Firefox / Safari `ClientHello`（含 `SCT`、Brotli `compress_certificate`、`ALPS`、Chrome 扩展随机乱序与 517B RFC 7685 `padding`），将临时 **X25519** 公钥嵌入 `key_share`、PSK HMAC-SHA256 认证标签隐藏于 `SessionID`；服务端回复多段 ~3–4 KB 真实体量 TLS 1.3 `ServerHello + CCS + 加密证书链`（客户端收到第 1 段即 1-RTT 完成鉴权，零额外延迟）并补发标准客户端 `CCS + Finished`。
  - **主动探测真实站点回落（`tls.fallback_addr`）**：未通过 PSK 认证的主动扫描、非法 SNI 或直接 `curl`/`openssl` 探测会被透明中继至真实 HTTPS 目标站（默认自动使用 `server_names[0]:443`，如 `www.microsoft.com:443`），返回真实合法 X.509 证书链与响应并 `FIN` 优雅关闭，彻底消除黑洞特征（合法代理流量热路径 0 开销）。
  - **虚拟多段 TLS 1.3 Record + QUIC 风格头部保护**：大流量突发时每 4–7 个满包声明一个 5–10 KB 的 `17 03 03` TLS Application Data 记录头，后续包省略 5B 记录头（节省带宽且仍保持逐包独立解密、抗 50% 丢包零队头阻塞），搭配 `AES-256(hpKey, AEADTag)` 计数器掩码与 RFC 6479 8128 包防重放窗口。
- **零内存分配热路径（`0 B/op, 0 allocs/op`）**：
  - 预留 54 字节 L2/L3/L4 头部空间的 `[1600]byte` 对象池，原地执行 AEAD 加密与 RFC 1071 增量校验和计算，完全绕开 `gopacket.SerializeLayers` / `gopacket.NewPacket` 开销。
  - **`fastcgo` 汇编 Trampoline**（`linux/amd64`，零 `//go:linkname`）：将 CGO 调用耗时从 `23.85 ns/op` 降至 **`3.19 ns/op`（提速 7.5 倍）**，驱动 `libpcap` 高速发包与非阻塞收包（空闲自动 `unix.Poll` 休眠）。
  - **纯 Go 零 CGO Linux 后端**：内置原生 `AF_PACKET` + 内核 cBPF（`CGO_ENABLED=0`），零动态库/glibc 依赖，内存占用低约 25%~36%。
  - **零 CGO Windows Npcap 后端**：运行时动态加载 `C:\Windows\System32\Npcap\wpcap.dll`（无需 MinGW/Npcap SDK 编译），自动将物理网卡 IP 映射为 `\Device\NPF_{GUID}`，并主动跳过 Clash TUN/Wintun 虚拟网卡避免回环。
- **Brutal 线速平滑、双向带宽协商与单流多管道条带化（`mode: brutal`、`stripe_conns`）**：
  - **丢包补偿 Brutal Pacer + 过载自保护**：实时解析 KCP/FEC 报文头，纯 ACK 帧零延迟直通，按客户端 IP 聚合共享令牌桶与 KCP 准入桶（`1.08 × target × fecFactor / (1 - loss)`）；当持续 `>55%` 丢包且实际交付速率停滞（硬限速端口雪崩特征）时自动温和降速，丢包回落至 `<32%` 后自动平滑恢复。
  - **加密通道自动协商带宽（`CtrlMagic 0x03`）**：建连后客户端与服务端自动协商 `min(服务端上限, 客户端带宽)`（默认 `250 Mbps`，**非必填**，不传参直接生效），同时 100% 向后兼容旧版本。
  - **自适应 FEC 校验包裁剪（`kcp.auto_fec`，默认开启）**：根据实时链路丢包率在加密发包前自动裁剪多余的 Reed-Solomon 校验包（`<1%` 丢包降为 `10/0` 省满 **30%** 流量与线速、`1–5%` → `10/1`、`5–14%` → `10/2`、`≥14%` → 瞬时拉满 `10/3`），采用“升档快（250–500ms）、降档慢（~4s/档）”防抖策略并同步更新 Brutal 线速系数，**100% 向后兼容旧版节点**。
  - **在途包感知多管道条带化（`stripe_conns: 2–8`）**：将单条 TCP 流透明拆分至 `N` 条独立 Fake-TCP + KCP 隧道并行传输，结合 KCP 实时在途包数（`txMaxSN - rxUNA`）自动避让丢包卡顿管道，在严重丢包晚高峰下实现**单线程吞吐翻倍**，同时服务端 100% 向后兼容旧版非条带客户端（`0x01` / `0x02` 自动嗅探）。
- **多协议入站与 Clash / OpenClash 原生集成**：
  - 原生支持 **VLESS v0**（TCP + UDP，UUID 鉴权，避免双重加密）、**SOCKS5**（`CONNECT` + `UDP ASSOCIATE`）与透明 **TCP 端口转发**。
  - 单进程多服务端汇聚（`endpoints`），内置 HTTP 服务自动提供 `/clash.yaml`（独立完整订阅，含防回环直连规则）、`/merge.yaml`（合并到现有订阅的覆写片段）及 `/proxies.yaml`（`proxy-providers` 节点源）。

## 系统架构

```text
[本机应用 / Clash Verge / OpenClash]                       [目标互联网]
        │ (VLESS TCP/UDP | SOCKS5 | Forward)                       ▲ (TCP / UDP)
        ▼                                                          │
  VLESS / SOCKS5 / Forward 入站                              目标地址拨号
        │                                                          ▲
        ▼                                                          │
  StripedConn（在途包感知多管道条带化）        ◄── 0x02/0x01 ──► stripeHub / prefixConn
        │                                                          ▲
        ▼                                                          │
  smux v2 连接池（16M/32M 高 BDP + 自动重连）   ◄── Streams ──► smux v2 服务端
        │                                                          ▲
        ▼                                                          │
  kcp-go v5（brutal 模式 + FEC + 按 IP 共享桶） ◄── KCP ──────► kcp-go 监听端
        │                                                          ▲
        ▼                                                          │
  Brutal 线速平滑器（按客户端 IP 共享令牌桶 + 纯 ACK 零延迟直通）
        │                                                          ▲
        ▼                                                          │
  AEAD (AES-256-GCM / ChaCha20) + AES-HP + 8128 包防重放窗口 + TLS 1.3 伪装
        │                                                          ▲
        ▼                                                          │
  有状态 Fake-TCP（54B 零拷贝帧池 + ClientMux / 四元组分流）
        │ (Eth + IPv4 + TCP 二层帧)                                ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET ◄═══ 公网 (Fake-TCP) ══► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh 防 RST)                     (+ nftables / iptables)
```

## 性能基准测试（`v1.2.1`）

### 微基准测试（1350B 载荷，`x86_64`）

| 测试项 | 单次耗时 | 内存分配 |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame`（Eth+IPv4+TCP 构包与校验和） | `399.3 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame`（零拷贝原始解析 + VLAN） | `346.6 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSealOpenAESGCM`（TLS 1.3 记录 + AES-HP + AEAD） | `608.3 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` 对比 **`BenchmarkFastCGO`** | `23.85 ns/op` → **`3.19 ns/op`** | `0 B/op`, `0 allocs/op`（**提速 7.5×**） |

### `fastcgo + libpcap` 对比 纯 Go `AF_PACKET`（`mode: brutal`、`4096` 窗口、TLS 1.3 + `aes-256-gcm`，单线程）

| 测试场景（`netns`，`x86_64`） | `fastcgo + libpcap` | 纯 Go `AF_PACKET` | 对比说明 |
| :--- | :---: | :---: | :--- |
| **极限吞吐**（0% 丢包，0ms RTT，无 FEC，256 MiB） | `178.58 MB/s`（内存 `40.0 MB`） | **`189.66 MB/s`**（内存 **`29.0 MB`**） | 纯 Go 内存省 **`27.5%`** |
| **标准加密 + FEC 10/3**（0% 丢包，20ms RTT，128 MiB） | **`140.48 MB/s`**（峰值 **`153.93 MB/s`**，内存 `44.2 MB`） | `119.19 MB/s`（内存 **`35.0 MB`**） | `fastcgo` 吞吐领先 **`+17.9%`**；纯 Go 内存省 **`20.8%`** |
| **高丢包单线程条带化**（双向 20% 丢包，150ms RTT，`stripe_conns: 3`，32 MiB） | **`10.35 MB/s`**（内存 `74.8 MB`） | `9.94 MB/s`（热态 **`11.52 MB/s`**，内存 **`59.8 MB`**） | 纯 Go 内存省 **`20.1%`** |

### 真实公网单线程（1-Stream）实测对比（`kcp-over-tcp v1.2.1` 对比 同节点直连 TCP+TLS BBR）

以下公网实测均在同一客户端容器内、紧邻时间窗口下针对**完全相同的 5 台 VPS（均开启 Linux BBR / BBRv3）**执行**纯单线程（1-stream）** 50 MiB HTTPS 下载对比（`v1.2.1` 开启 TLS 1.3 REALITY 风格伪装 + `FEC 10/3` + `4096` 窗口 + `mode: brutal` 按 IP 共享桶 + 带宽自动协商 + 过载自保护）：

| 匿名测试节点（端口 / 链路环境） | RTT / 丢包 | 直连 TCP+TLS（BBR） | `kcp-over-tcp v1.2.1` | 单线程加速倍数 |
| :--- | :---: | ---: | ---: | ---: |
| **日本节点 A**（`1000M`，BBRv3，`stripe: 3`） | `~169ms` / `6.7%` | `4.49 MB/s`（峰值 `8.71 MB/s`） | **`15.93 MB/s`**（峰值 **`20.54 MB/s`**） | **`3.6×`** |
| **日本节点 B**（`1000M`，BBRv3，`stripe: 3`） | `~74ms` / `6.7%` | `0.28 MB/s`（峰值 `0.35 MB/s`） | **`11.82 MB/s`**（峰值 **`13.20 MB/s`**） | **`41.9×`** |
| **香港节点 A**（`312M` 上行，BBR，`stripe: 3`） | `~44ms` / TCP 限速 | `0.14 MB/s`（峰值 `0.15 MB/s`） | **`12.70 MB/s`**（峰值 **`13.45 MB/s`**） | **`91.0×`** |
| **香港节点 B**（`287M` 上行，BBR，`stripe: 3`） | `~36ms` / TCP 限速 | `0.70 MB/s`（峰值 `0.98 MB/s`） | **`7.60 MB/s`**（峰值 **`7.94 MB/s`**） | **`10.8×`** |
| **香港节点 C**（`200M`，BBR，`stripe: 1`） | `~34ms` / `13.3%` | `0.91 MB/s`（峰值 `1.20 MB/s`） | **`13.30 MB/s`**（峰值 **`14.62 MB/s`**） | **`14.6×`** |

### `kcp.bandwidth_mbps` 参数推荐算法与配置指南

`bandwidth_mbps` **不是** VPS 在机房本地跑 Speedtest 看到的网卡口子（例如东京机房内网测出 4.5 Gbps），而是输入给 Brutal 丢包补偿器的**目标有效吞吐（Goodput）**。实际发往公网的线路速率由以下公式决定：

```text
实际线速 (WireRate) = bandwidth_mbps × FEC系数 × 1.08 / (1 - min(实时丢包率, brutal_max_loss))
```

- 在默认 `FEC 10/3`（`FEC系数 = 1.30`）下，实际线上发包速率在 0% 丢包时约为 **`1.4× bandwidth_mbps`**，在 50% 丢包（`brutal_max_loss = 0.50`）时会补偿放大到 **`2.8× bandwidth_mbps`**。
- 整条代理链路存在**三个独立瓶颈**，`bandwidth_mbps` 必须对齐其中**最窄**的那一段：

```text
实际瓶颈 (PathBottleneck) = min(VPS上行端口, 本地宽带下行, 跨境骨干/国际出口可用带宽)
```

> **为什么 4.5 Gbps 上行口的 VPS 不能填 `4500`，而只建议配 `400`？**
> 机房本地 Speedtest 测出的只是 `VPS上行端口`（到同城测速点的速率），并不代表跨国回到你本地运营商的 `跨境国际出口可用带宽`。如果跨境出口实际只能承载 ~300–500 Mbps 线速，填 `4500` 会让 KCP+Brutal 以数 Gbps 狂轰跨境边界路由器，瞬间触发 >90% 尾部丢包与严重 RTO 风暴，单线程速度反而**不升反降**（实测该节点 `300M / 500M` 均稳定在 ~14.2 MB/s，调到 `800M` 后反而掉至 13.4 MB/s，因此取平台中值 **`400`** 最优）。

#### 一键省流带宽测速与推荐脚本（`scripts/bench-bandwidth.sh`）

> **配置与省流提醒**：不确定服务端该填多少 `bandwidth_mbps`？项目内置了**低流量零依赖测速脚本** [scripts/bench-bandwidth.sh](scripts/bench-bandwidth.sh)，默认采用极小流量探针（**不主动跑消耗 200–400 MiB 的 Ookla speedtest**），对按流量计费机器与 20M 小带宽机器友好：

```bash
# 1. 在 VPS 服务端运行（≤60M 小口仅消耗 ~3 MiB；>60M 大口自动消耗突发信用并测稳态，共 ~43 MiB，远小于 speedtest 的 300+ MiB）：
#    实测 VPS 真实持续上行端口并直接输出推荐的 bandwidth_mbps、stripe_conns、burst 与部署命令
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500

# 2. 在客户端只读测速（默认仅 ~4 MiB，不修改配置）：实测链路 RTT/丢包 与 纯单线程（1-Stream）HTTPS 下载速度
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. 在 Linux 客户端自动探测拐点（默认 4 MiB/档，到达拐点或下降立即早停省流，退出自动还原配置）：
#    内置三档预设：--preset small (10,14,18,24) | medium (60,110,160,220) | large (200,350,500,700)
#    注意：因 v1.2+ 会双向协商 min(服务端, 客户端)，测高速阶梯前请先将服务端临时调高
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small   # 20M 小带宽用 small (~12-16 MiB 总流量)；1G 大口用 --preset large --size-mb 6
```

#### 三步算出你的机器应该配多少

1. **懒人免算（推荐默认）**：
   直接不填或保持默认 **`250`**（`deploy.sh` 与 `install-windows.ps1` 均已内置默认 `--bandwidth 250`、`--stripe 3`，**不强制要求选择**）。客户端与服务端建连后会自动按 IP 协商 `min(服务端, 客户端)`，且内置过载自保护，遇到硬限速端口雪崩会自动温和回落。
2. **小带宽 / 硬限速 VPS（`VPS上行端口 ≤ 350 Mbps`，如 20M / 200M / 300M 端口）**：
   先在 VPS 运行 `./scripts/bench-bandwidth.sh server`（仅耗 ~3 MiB）确认真实**上行（Upload）**速率，再按公式估算：
   ```text
   推荐 bandwidth_mbps ≈ min(VPS真实上行, 本地宽带下行) × K
   ```
   - **20M–50M 小带宽 + 重丢包 / 按流量计费 VPS**：取 `K = 0.65 ~ 0.75`（例如 **20M 端口** + `FEC 10/3` → 配 **`12 – 14`**），同时建议设 **`stripe_conns: 1`**（避免多管道在 20M 窄口上争抢加剧重传）、**`brutal_max_loss: 0.30`**、**`brutal_burst_kb: 16`**、`sndwnd/rcvwnd: 1024`。若为**按流量严格计费**且可接受轻度重传，改用 `FEC 10/2` 或 `FEC 0/0` 可直接省下 20%–30% 冗余流量。
   - **200M–300M 高丢包 + `FEC 10/3`**：取 `K = 0.70 ~ 0.80`（给 FEC 和重传留出端口余量，避免触发机房硬限速；例如 200M 硬限速 → **`140`**，285M 上行口 → **`220`**）。
   - **200M–300M 低丢包优质线路 或 关闭 FEC**：取 `K = 0.85 ~ 0.95`（例如 200M 优质口 → 配 **`200`** + `stripe_conns: 1`；312M 上行口 → 配 **`300`**）。
3. **大口子 VPS（`VPS上行端口 ≥ 1000 Mbps`，瓶颈在跨境国际出口）**：
   跨境出口带宽无法靠本机测速得出，用客户端 `--preset large` 拐点探测 1 分钟即可定型：
   - 从 **`200–300`** 起步，只要单线程速度**不再明显上升甚至开始回落**，脚本会自动早停并输出拐点值（例如 `300–500` 持平、`800` 下降 → 选 **`400`**；持续涨到 `600` 见顶、`800` 回落 → 选 **`600`**）。

| 常见机器场景 | VPS 实测上行口 | 推荐 `bandwidth_mbps` | 推荐 `stripe_conns` / 备注 |
| :--- | :---: | :---: | :--- |
| **默认 / 懒得测** | 任意 | **`250`**（默认，自动协商） | `3` |
| **20M–50M 小带宽（重丢包 / 按流量计费）** | `20 – 50 Mbps` | **`12 – 35`**（20M 配 **`14`**） | **`1`**（`burst: 16`, `max_loss: 0.30`, 省流可改 `FEC 0/0`） |
| **200M 硬限速端口（高丢包 / 低丢包）** | `200 Mbps` | **`140`**（高丢包）/ **`180–200`**（低丢包） | `3`（高丢包）/ `1`（低丢包） |
| **300M 端口（高丢包 / 非对称口）** | `280 – 312 Mbps` | **`220 – 300`** | `3` |
| **1G / 10G 大口（晚高峰重丢包线路）** | `≥ 1000 Mbps` | **`300 – 450`** | `3` |
| **1G / 10G 大口（跨境余量充足线路）** | `≥ 1000 Mbps` | **`500 – 700`** | `3` |

> **服务端与客户端分工原则**：**服务端**按该 VPS 自身的合理上限配置（`min(VPS上行, 跨境出口)`），**客户端**按本地宽带下行（或保持默认 `250`）配置；两端建连时会自动通过加密控制帧取 `min(服务端, 客户端)` 生效，无需两端手动反复对齐。

---

## 快速开始（一键部署）

> **获取方式**：请从 **GitHub Releases** 页面下载对应平台的预编译发布包（无需安装 Go 编译环境，包内已包含预编译二进制、`scripts/deploy.sh` 与 `scripts/bench-bandwidth.sh`；`git clone` 仅包含源码，如需自行编译请看下方[从源码编译](#从源码编译)）。

### 1. 部署 Linux 服务端

> **提示**：`deploy.sh` 会自动识别解压目录中的预编译二进制并内置带宽测试集成。交互部署时未传 `--bandwidth` 会询问是否自动测速（默认回车跳过、零测试流量，直接用 `250 Mbps` 自动协商默认值），也可加 `--auto-bandwidth` 直接自动测速配参；随时也可单独运行 `./scripts/deploy.sh bench server`。

```bash
# 1) 从 GitHub Releases 拉取最新版发布包（x86_64；ARM64 请替换为 kcp-over-tcp-linux-arm64.tar.gz）
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) 一键部署服务端（自动使用包内 kcp-over-tcp-fastcgo，交互提示是否测速，回车跳过）
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3

# 可选：自动轻量测速配参（≤60M 小口仅耗 ~3 MiB；>60M 大口 ~43 MiB；支持 --bench-detailed）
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
```

查看运行状态或彻底卸载：

```bash
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

### 3. Windows 桌面端一键部署（无 Linux / 无软路由）+ Clash 接入

从 **GitHub Releases** 下载 `kcp-over-tcp-windows-amd64.zip` 解压，直接双击 **`一键安装.bat`**（交互向导），或在解压目录中打开 PowerShell 直接执行单行命令（脚本自动 UAC 提权并完整保留全部参数，支持 `-Hosts` 别名，默认开启 `mode: brutal` + `stripe_conns: 3`）：

```powershell
# 交互式安装向导（自动检查/引导安装 Npcap、注册开机后台任务、唤起 Clash 导入）
.\install-windows.ps1

# 非交互多节点一键安装 + 自动唤起 Clash Verge Rev / Mihomo Party 导入（单行可直接复制）
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash

# 查看运行状态/日志 或 彻底卸载并清理防火墙规则
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

启动后，`kcp-over-tcp.exe` 会自动动态加载 Npcap（`wpcap.dll`）、跳过 Clash TUN/Wintun 虚拟网卡绑定物理以太网/Wi-Fi、自动下发 Windows 防火墙防 RST 规则，并在本机提供三个 Clash 订阅地址：

| 本地地址 | 适用场景 |
| :--- | :--- |
| `http://127.0.0.1:18080/clash.yaml` | **独立完整订阅** — 直接粘贴到 Clash Verge Rev / Mihomo Party / FlClash 一键导入（已自动生成 `proxy-groups` 及所有服务端 IP 的防回环 `DIRECT` 规则，完全兼容 TUN 模式） |
| `http://127.0.0.1:18080/merge.yaml` | **合并到现有订阅** — 粘贴到 Clash Verge Rev / Mihomo Party 的 Merge/全局覆写中，将 FakeTCP 节点和防回环规则安全并入已有订阅 |
| `http://127.0.0.1:18080/proxies.yaml` | **纯 `proxy-providers` 节点源** — 供 OpenClash 或自定义 Mihomo 配置引用 |

---

## 从源码编译

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux 高性能 fastcgo 汇编 + libpcap 版（推荐，需 libpcap-dev 与 gcc）
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux 零 CGO 纯 Go 静态版（原生 AF_PACKET + 内核 cBPF，零外部依赖）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 3. Windows amd64 单文件版（零 CGO 交叉编译，运行时动态加载 Npcap wpcap.dll，无需 MinGW/Npcap SDK）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# 运行全量单元测试、加密、Fake-TCP、KCP/smux、SOCKS5、VLESS 与 E2E 竞争检测
go test -tags pcap ./... -race
```

---

## OpenClash / Mihomo 集成

多节点局域网网关完整示例见 [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml)。

### 方式 A：`proxy-providers` 订阅集成（推荐）

在 `client.yaml` 开启 `clash_provider` 后，在 OpenClash / Mihomo 中添加：

```yaml
proxy-providers:
  kcp-faketcp:
    type: http
    url: "http://192.168.1.4:18080/proxies.yaml"
    interval: 3600
    path: ./proxy_providers/kcp-faketcp.yaml
    health-check:
      enable: true
      url: http://www.gstatic.com/generate_204
      interval: 300
```

### 方式 B：直连节点或 `dialer-proxy` 链式加速

```yaml
proxies:
  - name: "kcp-faketcp-vless"
    type: vless
    server: 192.168.1.4
    port: 10811
    uuid: "11111111-2222-3333-4444-555555555555"
    udp: true
    tls: false
    network: tcp

  # 可选：通过 FakeTCP 隧道链式加速任意已有落地节点
  - name: "landing-via-kcp"
    type: vless
    server: landing.example.com
    port: 443
    uuid: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    udp: true
    dialer-proxy: "kcp-faketcp-vless"
```

---

## 防火墙与内核 `RST` 抑制

由于 `kcp-over-tcp` 在操作系统协议栈之下直接收发原始二层 TCP 帧，宿主机防火墙**必须**拦截入站 Fake-TCP 数据包，避免内核协议栈将其误判为未知连接并回发 `RST` 导致 NAT 状态中断。

默认情况下程序**不会主动修改系统防火墙**，仅在显式传入 `--auto-firewall` 时于启动时自动下发精确规则并在退出时自动清理。也可手动打印各平台规则：

```bash
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend nftables
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend iptables
./kcp-over-tcp firewall-rules -c configs/client.example.yaml --os windows --backend netsh
```

> **Windows 客户端注意**：请确保已安装 **Npcap** 且 **Windows Defender 防火墙处于开启状态**，否则系统 `tcpip.sys` 会向远端回发 TCP `RST`。

---

## 配置文件示例

- [configs/server.example.yaml](configs/server.example.yaml) — Linux 服务端配置（TLS 1.3 SNI 白名单 `server_names` + FEC）
- [configs/client.example.yaml](configs/client.example.yaml) — 单节点 SOCKS5 客户端配置
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — 多节点 VLESS 网关 + OpenClash `proxy-providers` HTTP 服务
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows 桌面端（无软路由）多节点 VLESS + Clash Verge Rev / Mihomo Party 配置

## 开源许可

本项目采用 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源许可协议 — 详见 [LICENSE](LICENSE)。
