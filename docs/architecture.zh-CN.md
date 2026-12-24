# 系统架构、核心原理与源码编译

[English](architecture.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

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
  Brutal 线速平滑 + 自适应 FEC 裁剪（按 IP 共享桶 + 纯 ACK 零延迟直通）
        │                                                          ▲
        ▼                                                          │
  AEAD (AES-256-GCM / ChaCha20) + AES-HP + 8128 包防重放窗口 + TLS 1.3 伪装
        │                                                          ▲
        ▼                                                          │
  有状态 Fake-TCP（54B 零拷贝帧池 + ClientMux / 四元组分流）
        │ (Eth + IPv4 + TCP 二层帧)                                ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET / bpf(4) ◄══ 公网 (Fake-TCP) ══► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh / pf 防 RST)                                (+ nftables / iptables)
```

---

## 核心技术详解

### 1. 有状态 Fake-TCP 与 L3/L4 协议头拟真
- 完整模拟标准 TCP 三次握手（`SYN` / `SYN-ACK` / `ACK`，携带 `MSS=1460`、`SACKPerm`、`Window Scale=7`），采用 RFC 1982 序列号回绕推进 `seq`/`ack`，且不在 Fake-TCP 层引入冗余重传或队头阻塞。
- **L3/L4 拟真加固**：
  - 动态 `PSH` 标志：满 MTU 突发流仅打纯 `ACK`，小包或间隔 >2ms 才置 `PSH|ACK`；
  - 自然波动 TCP 接收窗口（`62000–65535`）、随机化初始 `IP ID`（含 `SYN-ACK`）、随机抖动 NAT 保活（`0.75×–1.50×`）及退出时优雅 `FIN|ACK` 挥手。

### 2. Xray REALITY 风格 TLS 1.3 深度伪装
- **Chrome 155 `ClientHello` 指纹**（对齐 `refraction-networking/utls` `HelloChrome_155` 与 Xray-core `hellochrome_155`，JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`）：包含 15 个加密套件（+ GREASE）、`X25519MLKEM768 (0x11ec)` 后量子混合密钥共享（基于标准库 `crypto/mlkem` 生成合法 ML-KEM-768 公钥 + 独立 X25519 公钥）、`ML-DSA-44/65/87 (0x0904–0x0906)`、`SCT (0x0012)`、Brotli `compress_certificate (0x001b)`、新版 `ALPS (0x44cd)`（仅 `http/1.1` ALPN 时按 Xray #7539 省略）、Chrome Root Store `trust_anchors (0xca34)`、BoringSSL `GREASE ECH (0xfe0d)`、Chrome 106+ 扩展随机乱序且不含 `padding (0x0015)`（约 1923–2019B、分 2 个 TCP 段发送，服务端内置有界乱序重组，并通过 Go 标准库 `crypto/tls` 完整解析）；将临时 **X25519** 公钥嵌入 `key_share`、PSK HMAC-SHA256 认证标签隐藏于 32 字节 `SessionID`。
- **1-RTT 鉴权与真实多段证书体量**：服务端回复 ~2.9–4.1 KB 的 3 段 TLS 1.3 `ServerHello + CCS + 加密证书链`（首段自包含认证信息，**保持 1-RTT 零额外握手延迟**），客户端补发标准 `ChangeCipherSpec + Finished` 后进入数据传输。
- **主动探测真实站点回落（`tls.fallback_addr`）**：未通过 PSK 认证的主动扫描、`openssl s_client`/`curl` 探测或非法 SNI 会被透明中继至真实 HTTPS 目标站（默认自动取 `tls.server_names[0]:443`，如 `www.microsoft.com:443`；设为 `"none"` 可关闭），返回真实合法 X.509 证书链与 HTTP/2 响应并优雅 `FIN|ACK` 关闭。内置严格 TCP 乱序重组缓冲与 `8192B` GRO 兼容抓包长度，完美支持现代 >1500B 后量子 ML-KEM768 多段 `ClientHello` 探测，且合法代理流量热路径 **0 开销**。
- **虚拟多段 TLS 1.3 Record + 头部保护**：大包突发（`>=1000B`）时每 4–7 包声明一个 5–10 KB 的 `17 03 03` TLS Application Data 记录头，后续包省略 5B 记录头（省带宽且仍保持逐包独立 AEAD 解密、丢包零队头阻塞），搭配 `AES-256(hpKey, AEADTag)` 计数器掩码与 RFC 6479 **8128 包** O(1) 防重放环形窗口。

### 3. 混合 BBRv3 / PCC Vivace / Brutal 调优、自适应 FEC 与多管道条带化
- **混合 `auto_tune` 拥塞与带宽控制器（默认开启）**：按客户端 IP 共享令牌桶与 KCP 准入桶，纯 ACK 帧零延迟直通，并在 `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` 状态机中融合多套开源算法思想：
  - **BBRv2/v3 机制**：`winMaxFilter` 三采样滑窗最大值滤波（发送 `10s` / 接收 `10min`，参考 Linux `win_minmax`）、主动 `PROBE_RTT`（`0.5×` 降速探底）及应用受限（app-limited）`probeUp` 防误降速保护；
  - **PCC Vivace + `phaseFate` 丢包归因**：基于接收端 OOB 物理丢包报告与 64 包滑窗 3-sigma 阶跃检测器（`lossTracker`），通过 `down/cruise/up` 分相位丢包桶区分随机链路丢包与硬限速拥塞；巡航期遇平坦 RTT 过载时发起交付速率锚定 `ProbeDown`（`0.35–0.80×`），并配合交付不变性与超额丢包效用保护快速收敛；
  - **WebRTC GCC Trendline 与无丢包 RTT 保护**：`rttTrendEstimator`（8 样本滑窗 OLS 斜率）结合 4s 快速 `PROBE_RTT` 与 Drain 超 `3s` 时的 `drain-rtt-rebase` 兜底，区分晚高峰 BGP 基线 RTT 跃升（自动 rebase `minSRTT` 并清除旧上限）与有丢包驻留队列（仅在伴随丢包时温和小降 `×0.94`）；严格无丢包（`retrans < 1%`、`lossEWMA < 1.5%`、非 RTO 主导且新鲜 OOB 丢包 `<2%`）用于 `auto_fec` 向 `0%` 回落，而降速免疫（`losslessRate`）放宽至残余 KCP 丢包 `<3%`、非 RTO 主导且新鲜 OOB 丢包 `<15%`，跳过 `queue-bloat`/`rtt-bloat`/`standing-queue` 降速并允许 `probeUp` 正常提速，KCP BDP 发送窗口仅在 `lossEWMA >= 4%` 时才按 `2×minSRTT` 钳制（否则 `refSRTT` 最高放开至 `500ms`）；
  - **空闲防反弹与昼夜 Careful Resume**：`<30s` 短空闲保留已学晚间上限，`≥30s` 长空闲清空旧峰值并以 `0.85×` 重启 `bbrStartup`；客户端 `fec-memory.json` 维护 **6 个 4 小时时段**的跨天 EWMA 昼夜先验，建连时结合 Safe Retreat 校验 RTT 偏差；
  - **静态回退与过载自保护**：关闭 `auto_tune: false` 时回退至传统 Brutal 公式（`1.08 × target × fecFactor / (1 - loss)`），持续 `>55%` 丢包且交付停滞时自动降速（`×0.85`），`<32%` 后平滑恢复。
- **加密通道自动协商（`CtrlMagic 0x03`）**：建连后客户端与服务端在加密 smux 通道内自动协商 `bandwidth_mbps`、`max_bandwidth_mbps`（取 `min(服务端, 客户端)`）、动态/扩展 FEC 能力位、Careful Resume 先验及初始 FEC 记忆（100% 向后兼容旧版本）。
- **自适应 FEC 校验包裁剪与 K=40 扩展档位（`kcp.auto_fec`，默认开启）**：
  - 在无锁发包热路径加密前采用 **1% 细粒度确定性分摊（fractional dithering）** 调节校验包，并在协商 `capDynamicFEC` / `capExtFEC` 后支持 `0% → 10/3 (10–30%) → 20/8 (40%) → 20/12 (50–60%) → 40/x (最高 95%)` 动态档位及 `tail`/`HARQ` 增量冗余；
  - **预热回落与 `ext-loss` 探测回滚/防抖**：持续无丢包自动平滑降至 `0%`（省满 30% 流量与线速）；常规 `loss` 与 K=40 `ext-loss` 升档均会挂接 `fecProbeActive` 校验窗口（BBR 固定线速下高丢包相对降幅 `≥22%` 且保留 `≥75%` 交付即放行，并保护已验证高随机丢包链路），确认硬限速导致交付停滞时自动回滚 FEC、重置峰值/巡航滤波并锁定 `knownWireCapBps`（同时钳制被拒 `probeUp` 单调不高于当前目标）；`ext-down` 启用 `4s` 升档后冷却、`2.5s` 步间冷却、`10%` 死区及分层步长（`cur≤40%` 每次最多 `-10%`，`>40%` 最多 `-15%`），杜绝 `1s` 级 `ext-down` ↔ `ext-loss` 抖动；
  - **空闲与稀疏流量保护（`≥ 12s` 自动恢复满额）**：空闲或稀疏发包绝不回落，且无持续流量达 `≥ 12s` 自动恢复配置满额保护新连接首包。
  - **100% 向后兼容旧版节点**（可设 `kcp.auto_fec: false` 锁定静态 FEC）。
- **带宽利用率与高 RTT 感知多管道条带化（`stripe_conns: 2–8` 或 `auto`）**：将单条 TCP 流透明拆分至 `N` 条独立 Fake-TCP + KCP 隧道并行传输，结合 KCP 实时在途包数（`txMaxSN - rxUNA`）自动避让丢包卡顿管道。在 `auto` 模式下，除丢包率外，高 RTT 高带宽线路（`SRTT ≥ 100ms` 且 `cap ≥ 300 Mbps`）即便 `0%` 丢包在大流量下也保持至少 `3` 管道，并根据 `liveRate / max_bandwidth_mbps` 利用率（`< 55%` 且 `≥ 16 Mbps` 时按 `{1,2,3,4,6,8}` 渐进扩管）配合 `+15%` 边际增益检验（无增益则立即回退并锁定 `60s` 上限）自适应调优；同时按**活跃传输会话数**（`2s` 内有进度）而非总注册槽位数计算 `perPipeBDP` 与 `senderQueueCap`，避免空闲备用管道稀释活跃管道发送窗口。

### 4. 零内存分配管线与多平台后端
- **零分配发包池**：预留 54 字节 L2/L3/L4 头部空间的 `[1600]byte` 对象池，原地执行 AEAD 加密与 RFC 1071 增量校验和（`0 B/op, 0 allocs/op`）。
- **`fastcgo` 汇编 Trampoline（`linux/amd64`，零 `//go:linkname`）**：将 `libpcap` CGO 调用耗时从 `24.06 ns/op` 降至 **`3.16 ns/op`（提速 7.6 倍）**，空闲自动 `unix.Poll` 休眠。
- **纯 Go 零 CGO Linux 后端（`CGO_ENABLED=0`）**：原生 `AF_PACKET` + 内核 cBPF，零 `.so`/glibc 依赖（完美兼容老旧 glibc `<2.32` / Alpine / 小内存 VPS，内存低约 20%–27%）。
- **零 CGO 编译 Windows Npcap 后端**：编译期零 CGO（无需 MinGW/Npcap SDK），运行时通过 Win32 `syscall.NewLazyDLL` 动态加载 `C:\Windows\System32\Npcap\wpcap.dll`，自动跳过 Clash TUN/Wintun 虚拟网卡绑定物理网卡。
- **纯 Go macOS `bpf(4)` + `pf` 后端（Demo 版 — 未经真机实测）**：支持 `darwin/arm64` 与 `darwin/amd64` 零 CGO 交叉编译（无需 Xcode/osxcross），直接打开 `/dev/bpfN` 并注入内核经典 BPF 过滤与 `BIOCSHDRCMPLT`，自动绕过 `utun` 识别物理 `en*` 出口网卡，并通过独立的 `com.apple/kcp-over-tcp` `pf` anchor 抑制内核 `RST`（仅限客户端模式，需 `sudo` 权限）。

---

## 从源码编译

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux 高性能 fastcgo 汇编 + libpcap 版（推荐，需 libpcap-dev 与 gcc）
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux 零 CGO 纯 Go 静态版（原生 AF_PACKET + 内核 cBPF，零外部依赖）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 3. Windows amd64 单文件版（零 CGO 交叉编译，运行时动态加载 Npcap wpcap.dll）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# 4. macOS Apple Silicon 与 Intel 客户端（Demo 版，零 CGO；/dev/bpf + pf）
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-arm64 ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-amd64 ./cmd/kcp-over-tcp

# 运行全量单元测试、加密、Fake-TCP、KCP/Brutal/AutoFEC、SOCKS5、VLESS 与 E2E 竞争检测
go test -tags pcap ./... -race
```
