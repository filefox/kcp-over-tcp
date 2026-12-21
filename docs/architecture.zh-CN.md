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

### 3. Brutal 线速平滑、自适应 FEC 与多管道条带化
- **丢包补偿 Brutal Pacer + 过载自保护**：实时解析 KCP/FEC 报文头，纯 ACK 帧零延迟直通，按客户端 IP 共享令牌桶与 KCP 准入桶（`1.08 × target × fecFactor / (1 - loss)`）；持续 `>55%` 丢包且实际 ACK 交付速率停滞（硬限速端口雪崩特征）时自动温和降速（`×0.85`），丢包回落至 `<32%` 后平滑恢复（`×1.10`）。
- **加密通道自动协商带宽（`CtrlMagic 0x03`）**：建连后客户端与服务端自动协商 `min(服务端上限, 客户端带宽)`（100% 向后兼容旧版本）。
- **自适应 FEC 校验包裁剪（`kcp.auto_fec`，默认开启）**：
  - 默认以**配置的满额 FEC 启动**（默认 `10/3` = `30%`，最高不超过配置的 `parity_shards`），在无锁发包热路径加密前采用 **1% 细粒度确定性分摊（fractional dithering）** 动态调节 `typeParity (0x00F2)` 校验包：
    - **10s 预热 + 平滑回落（最低 `0%` / `10/0`）**：仅在持续有流（`250ms–1s` 窗口内 `≥16 PUSH/s`）且无丢包（`< 1%`）时，前 **10s** 锁定满额 `30%` 保护短请求，随后每 **2s 平滑回落 1%**（约 `30s` 降至 `20%`、`50s` 降至 `10%`、`70s` 归零至 `0%`），最高省 **30%** 公网流量、线速与加密/发包 CPU，并平滑同步 Brutal `fecFactor`（`1.30 → 1.00`）；
    - **丢包快速上涨（最高配置值）**：出现 `≥ 1%` 丢包约 ~500ms 按 `+5%`/档位快速升档，遇突发重丢包（`≥ 14%`）250ms 瞬时拉满至配置值（`30%`）；
    - **空闲与稀疏流量保护（`≥ 12s` 自动恢复满额）**：空闲或稀疏发包绝不回落，且无持续流量达 `≥ 12s`（自动排除后台 smux 保活包干扰）自动涨回配置的满额 `30%`（`10/3`），防止长时间无新连接时首包丢包失败。
  - **100% 向后兼容旧版节点**（可设 `kcp.auto_fec: false` 锁定静态 FEC）。
- **在途包感知多管道条带化（`stripe_conns: 2–8`）**：将单条 TCP 流透明拆分至 `N` 条独立 Fake-TCP + KCP 隧道并行传输，结合 KCP 实时在途包数（`txMaxSN - rxUNA`）自动避让丢包卡顿管道。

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
