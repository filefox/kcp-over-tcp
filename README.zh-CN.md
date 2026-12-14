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

- **有状态 Fake-TCP 与 NAT 穿透**：完整模拟标准 TCP 三次握手（`SYN` / `SYN-ACK` / `ACK`，携带 `MSS=1460`、`SACKPerm`、`Window Scale=7`），采用 RFC 1982 序列号回绕计算推进 `seq`/`ack`，支持 NAT 保活与窗口内合法 `RST` 校验，且不在 Fake-TCP 层引入冗余重传或队头阻塞。
- **Xray 风格 TLS 1.3 伪装**：
  - **1-RTT 认证握手**：构造可被 Go 标准库 `crypto/tls` 正常解析的 `chrome` / `firefox` / `safari` TLS 1.3 `ClientHello`，将临时 **X25519** 公钥嵌入 `key_share`、随机数嵌入 `Random`，并把绑定 `ISN_c || ISN_s || SNI` 的 PSK HMAC-SHA256 认证标签隐藏在 32 字节 `SessionID` 中。
  - **服务端 SNI 白名单与静默丢弃**：支持 `server_names` 校验，未认证探测包、重放握手包与非法 SNI 一律静默丢弃，绝不回发 `RST`。
  - **TLS 1.3 记录封装 + QUIC 风格头部保护**：数据帧统一封装为标准 `17 03 03 <len>` Application Data 记录，8 字节防重放计数器通过 `AES-256(hpKey, AEADTag)` 异或掩码，消除线路上的明文递增特征。
- **零内存分配热路径（`0 B/op, 0 allocs/op`）**：
  - 预留 54 字节 L2/L3/L4 头部空间的 `[1600]byte` 对象池，原地执行 AEAD 加密与 RFC 1071 增量校验和计算，完全绕开 `gopacket.SerializeLayers` / `gopacket.NewPacket` 开销。
  - **`fastcgo` 汇编 Trampoline**（`linux/amd64`，零 `//go:linkname`）：将 CGO 调用耗时从 `23.05 ns/op` 降至 **`3.12 ns/op`（提速 7.4 倍）**，驱动 `libpcap` 高速发包与非阻塞收包（空闲自动 `unix.Poll` 休眠）。
  - **纯 Go 零 CGO Linux 后端**：内置原生 `AF_PACKET` + 内核 cBPF（`CGO_ENABLED=0`），零动态库/glibc 依赖，内存占用低约 25%~36%。
  - **零 CGO Windows Npcap 后端**：运行时动态加载 `C:\Windows\System32\Npcap\wpcap.dll`（无需 MinGW/Npcap SDK 编译），自动将物理网卡 IP 映射为 `\Device\NPF_{GUID}`，并主动跳过 Clash TUN/Wintun 虚拟网卡避免回环。
- **Brutal 线速平滑与单流多管道条带化（`mode: brutal`、`stripe_conns`）**：
  - **丢包补偿 Brutal Pacer**：实时解析 KCP/FEC 报文头，纯 ACK 帧零延迟直通，按 `PUSH` 序列号估算实时丢包率并按客户端 IP 聚合共享令牌桶与 KCP 准入速率（`1.08 × target × fecFactor / (1 - loss)`），多管道协同发包不触发 ISP 突发限速。
  - **在途包感知多管道条带化（`stripe_conns: 2–8`）**：将单条 TCP 流透明拆分至 `N` 条独立 Fake-TCP + KCP 隧道并行传输，结合 KCP 实时在途包数（`txMaxSN - rxUNA`）自动避让丢包卡顿管道，在严重丢包晚高峰下实现**单线程吞吐翻倍**，同时服务端 100% 向后兼容旧版非条带客户端。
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
  AEAD (AES-256-GCM / ChaCha20) + AES-HP + 128 位防重放 + TLS 1.3 伪装
        │                                                          ▲
        ▼                                                          │
  有状态 Fake-TCP（54B 零拷贝帧池 + ClientMux / 四元组分流）
        │ (Eth + IPv4 + TCP 二层帧)                                ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET ◄═══ 公网 (Fake-TCP) ══► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh 防 RST)                     (+ nftables / iptables)
```

## 性能基准测试

### 微基准测试（1350B 载荷，`x86_64`）

| 测试项 | 单次耗时 | 内存分配 |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame`（Eth+IPv4+TCP 构包与校验和） | `333.2 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame`（零拷贝原始解析 + VLAN） | `335.9 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSealOpenAESGCM`（TLS 1.3 记录 + AES-HP + AEAD） | `590.2 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` 对比 **`BenchmarkFastCGO`** | `23.05 ns/op` → **`3.12 ns/op`** | `0 B/op`, `0 allocs/op`（**提速 7.4×**） |

### `fastcgo + libpcap` 对比 纯 Go `AF_PACKET`（`x86_64`，TLS 1.3 + `aes-256-gcm` + KCP `fast2`）

| 测试场景 | `fastcgo + libpcap` | 纯 Go `AF_PACKET` | 差异说明 |
| :--- | :---: | :---: | :--- |
| **极限吞吐**（`netns`，0% 丢包，0ms RTT，无 FEC，512 MiB） | **`262.13 MB/s`**（内存 `47.8 MB`） | `225.52 MB/s`（内存 **`35.1 MB`**） | `fastcgo` 吞吐领先 **`+16.2%`** |
| **标准加密 + FEC**（`netns`，0% 丢包，20ms RTT，FEC 10/3） | **`99.26 MB/s`**（内存 `44.0 MB`） | `88.10 MB/s`（内存 **`33.0 MB`**） | `fastcgo` 吞吐领先 **`+12.7%`** |
| **真实公网 A/B/A/B**（家庭宽带，~68ms RTT，FEC 10/3） | **`17.28 MB/s`**（峰值 `19.01 MB/s`） | `16.67 MB/s`（峰值 `18.19 MB/s`） | `fastcgo` 速度 `+3.7%` / CPU `-3.4%`；纯 Go 内存省 `23%~36%` |

### 真实高丢包跨国公网 1 GiB 文件下载（`fast2`，`FEC 10/3`，TLS 1.3 Chrome）

| 公网链路环境 | 直连 TCP | `kcp-over-tcp` (VLESS/SOCKS5) | 提速倍率 | 内核 `RST` / 完整性 |
| :--- | :---: | :---: | :---: | :---: |
| **20% 丢包，~193ms RTT**（家庭宽带晚高峰） | `18.8 KB/s` | **`4.99 MB/s`**（~40 Mbps） | **265×** | `RST=0`，1 GiB SHA-256 完全一致 |
| **45% 丢包，~120ms RTT**（家庭宽带晚高峰） | `1.93 MB/s` | **`5.03 MB/s`**（~40.2 Mbps） | **2.61×** | `RST=0`，0 重连 |
| **~0% 丢包，~105ms RTT**（跨洋 VPS 链路） | `26.65 MB/s` | **`12.43–12.78 MB/s`**（线路峰值 `18.9 MB/s`） | — | `RST=0`，1 GiB SHA-256 完全一致 |

### `v1.1.0` 单线程（1-Stream）极限优化：Brutal 共享限速 + 在途包感知多管道条带化

#### 1. `netns` 隔离基准（150ms RTT、双向 20% 丢包，单线程 32 MiB）

| 配置方案 | 冷态 Run 1 | 热态 Run 2 | 均值 | 对比单管道提升 |
| :--- | ---: | ---: | ---: | ---: |
| `stripe_conns: 1`（`mode: brutal`，`bw=300` 基线） | `6.03 MB/s` | `7.45 MB/s` | **`6.74 MB/s`** | 基准 |
| `stripe_conns: 3` + `InFlight` 调度（`bw=150/pipe`） | `10.34 MB/s` | **`15.61 MB/s`** | **`12.98 MB/s`** | **`+92.6%`**（热态 **`+109.5%`**） |
| `stripe_conns: 4` + `InFlight` 调度（`bw=300/pipe`） | `7.83 MB/s` | **`17.43 MB/s`** | **`12.63 MB/s`** | 热态 **`+134.0%`** |

#### 2. 晚高峰高丢包公网单线程（1-Stream）50 MiB HTTPS 实测（`FEC 10/3`，`sndwnd/rcvwnd=4096`）

| 匿名测试节点（端口上限） | 优化前基线 | `mode: brutal` 单管道 | `v1.1.0` 共享桶 + `stripe_conns: 3` | 单线程综合提升 |
| :--- | ---: | ---: | ---: | ---: |
| **日本节点 A**（`1000M`，高丢包） | `7.73 MB/s` | `6.05–8.86 MB/s` | **`14.17–16.27 MB/s`** | **`+83% ~ +110%`**（较晚高峰单管道 **`+134%`**） |
| **日本节点 B**（`1000M`，晚高峰 ~48% 丢包） | `7.16 MB/s` | `4.89–10.98 MB/s` | **`10.73–12.41 MB/s`** | **`+73%`**（较晚高峰单管道 **`+154%`**） |
| **香港节点 A**（`1000M`，高丢包） | `3.52 MB/s` | `4.32–7.06 MB/s` | **`10.84–12.36 MB/s`** | **`+208% ~ +251%`** |
| **香港节点 B**（`300M`，高丢包） | — | `4.62 MB/s` | **`9.02–9.42 MB/s`** | 较单管道 **`+95% ~ +104%`** |
| **香港节点 C**（`200M`，低丢包） | `13.39 MB/s` | **`21.51 MB/s`** | 推荐 `stripe_conns: 1`（免条带开销） | **`+60.6%`**（跑满 200M 端口 ~86%） |

> **调优建议**：
> - `kcp.bandwidth_mbps` 应设为实际瓶颈带宽（例如 200M 端口填 `200`，家庭宽带晚高峰填 `250–300`）；服务端会自动按客户端 IP 共享令牌桶与 KCP 准入桶，多管道并发也不会触发 ISP/端口超速限流。
> - 高丢包节点推荐 `stripe_conns: 3`（配合 `conn_num: 3`）彻底消除单会话 KCP RTO 队头阻塞；低丢包优质线路可在单节点下覆写 `stripe_conns: 1`。

---

## 快速开始（一键部署）

### 1. 部署 Linux 服务端

```bash
git clone <repo-url> kcp-over-tcp && cd kcp-over-tcp
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3
```

若使用 Release 预编译安装包（无需安装 Go 环境）：

```bash
sudo ./deploy.sh server --binary ./kcp-over-tcp-fastcgo --port 40443 --sni www.microsoft.com --fec 10/3
# 或零依赖纯 Go 静态版（适合老系统/小内存/Alpine）：
sudo ./deploy.sh server --binary ./kcp-over-tcp-static --no-cgo --port 40443 --sni www.microsoft.com --fec 10/3
```

### 2. 部署 Linux 客户端 / OpenClash 局域网网关

```bash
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

下载 Release 中的 `kcp-over-tcp-windows-amd64.zip` 解压，直接双击 **`一键安装.bat`**（交互向导），或在普通/管理员 PowerShell 中直接执行单行命令（脚本自动 UAC 提权并完整保留全部参数，支持 `-Hosts` 别名，默认开启 `mode: brutal` + `stripe_conns: 3`）：

```powershell
# 交互式安装向导（自动检查/引导安装 Npcap、注册开机后台任务、唤起 Clash 导入）
.\scripts\install-windows.ps1

# 非交互多节点一键安装 + 自动唤起 Clash Verge Rev / Mihomo Party 导入（单行可直接复制）
.\scripts\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<服务端PSK>" -SNI "www.microsoft.com" -OpenClash

# 查看运行状态/日志 或 彻底卸载并清理防火墙规则
.\scripts\install-windows.ps1 -Status
.\scripts\install-windows.ps1 -Uninstall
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
