# 系统架构、核心原理与源码编译

[English](architecture.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

## 系统架构

```text
[本机应用 / Clash Verge / OpenClash]                       [目标互联网]
        │ (VLESS / HTTP / SOCKS5 / Forward + Clash)                ▲ (TCP / UDP)
        ▼                                                          │
  VLESS / HTTP / SOCKS5 / Forward 入站                       目标地址拨号
        │                                                          ▲
        ▼                                                          │
  StripedConn (0x01/0x02/0x03/0x04)          ◄── 多管道 ──► stripeHub / prefixConn
        │                                                          ▲
        ▼                                                          │
  smux v2 连接池（高 BDP + DNS 热切换 + 重连）◄── Streams ──► smux v2 服务端
        │                                                          ▲
        ▼                                                          │
  kcp-go v5（brutal + StreamFEC + RS-HARQ 回退） ◄──► kcp-go 监听端
        │                                                          ▲
        ▼                                                          │
  混合 auto_tune + 自适应 FEC（RACK + OWD v2 + 硬限速保护 + 按 IP 共享桶 + 纯 ACK 零延迟直通）
        │                                                          ▲
        ▼                                                          │
  AEAD（auto: AES-128/256-GCM / ChaCha20）+ AES-HP + v2 封装（填充/保活/close_notify）
  + 8128 防重放 + 后量子混合 TLS 1.3（X25519MLKEM768）伪装
        │                                                          ▲
        ▼                                                          │
  双栈有状态 Fake-TCP（IPv4/IPv6、2-block SACK、四次挥手 FIN、ClientMux / 多端口分流）
        │ (Eth + IPv4/IPv6 + TCP 二层帧)                           ▲
        ▼                                                          │
  AF_PACKET / bpf(4) / WinDivert / Npcap ◄═ 公网 ═► AF_PACKET / bpf(4)
  (+ nftables / iptables / netsh / pf 防 RST)      (+ NFQUEUE share_port + 安全 SOCK_DESTROY
                                                    + listen_ports 自动分流 + nftables/iptables)
```

---

## 代码模块布局

| 路径 | 职责 |
| :--- | :--- |
| `pkg/dns` | 内置 RFC 1035 分流 DNS 引擎（DoH/TCP/UDP 上游、TTL LRU 缓存、双栈 FakeIP 池与反查） |
| `pkg/routing` | TLS SNI / HTTP Host / QUIC v1 Initial SNI 嗅探、域名 Trie 与 CIDR 集合、`.srs`/文本规则集、内置分流规则、信道感知 `Balancer` 与统一 TCP/UDP `Dispatcher` |
| `pkg/inbound/mixed` | 单端口自适应入站，按首字节复用 SOCKS5（TCP+UDP）、SOCKS4/4a、HTTP/CONNECT 与可选 VLESS v0 |
| `pkg/inbound/tun` | 跨平台 TUN 虚拟网卡（Linux `/dev/net/tun`、macOS `utun`、Windows Wintun）+ gVisor 用户态协议栈（`-tags lite` 裁剪为存根） |
| `pkg/inbound/tproxy` | Linux 原生透明代理（`IP_TRANSPARENT`、`SO_MARK` 回包旁路、独立 `inet kot_tproxy` nftables 表） |
| `pkg/inbound/sysproxy` | OS 系统代理自动托管（Windows 注册表 / macOS `networksetup` / Linux GNOME `gsettings`）及快照恢复 |
| `pkg/transport` | 统一多传输层抽象（`Capabilities`、`PacketSession`、`ServerPacketConn`、`StreamSession`、`Dialer`）与 Happy Eyeballs v3 错峰竞速 |
| `pkg/transport/udpmasq` | Tier-2 零特权 UDP/HTTP3-Masquerade：真实 RFC 9000/9001 QUIC v1 Initial（`QUICChrome_146` / `Firefox 148` / `Safari 26.3`、`X25519MLKEM768` + `AES-128-ECB` HP）、Handshake 航班、1-RTT Short Header HP（`0x40..0x7F`）、伪装反代、自动跳过占用端口与原地 `HopPort` |
| `pkg/transport/xhttp` | Tier-3 零特权标准 TCP/XHTTP 分离 `GET`/`POST` 流（HTTP/2+TLS 或明文 HTTP、时间窗 HMAC 鉴权、内层 X25519+PSK AEAD 与回落代理） |
| `pkg/uri` | `kot://` 分享链接编解码与终端二维码（UTF-8 半块 / 纯 ASCII）渲染 |
| `cmd/kot` | CLI 入口、`init`/`run`/`share` 子命令、无特权/特权多传输分发、本地网络漫游监听、`SIGHUP` 全传输层热重载与防火墙管理 |
| `internal/config` | YAML 解析、`v3.0.0` 零配置最优默认（含 `mixed`、`tun`、`tproxy`、`dns`、`routing`、`sysproxy`）、O(1) `PortRange` 合并与确定性采样、多传输参数校验 |
| `internal/rawlink` | 多平台收发与探测后端（Linux 默认零 CGO `AF_PACKET`、L3 原始 TCP、`wpcap.dll`、Windows 动态 `WinDivert.dll`、`/dev/bpf`、权限预检与 `NetWatcher` 漫游监听） |
| `internal/nfqueue` | Linux 纯 Go 零 CGO `NFQUEUE`（`fail-open bypass`）与 `conntrack mark` 端口复用收发 |
| `internal/firewall` | `nftables` / `iptables` / `netsh` / `pf` 防 `RST`、O(1) 端口区间规则、`share_port` 动态超时集合与低版本 Linux（`< 5.3`）三级回退 |
| `internal/netbind` | 跨平台服务端 `outbound_interface` 出口绑定（覆盖 TCP/UDP、Full-Cone NAT、探测回落、TLS 指纹采样与 DNS 查询） |
| `internal/packet` | 以太网/IPv4/IPv6/TCP 帧编解码、RFC 1071 增量校验和与 AVX2 `TCPChecksum` |
| `internal/faketcp` | 双栈有状态 Fake-TCP、`ClientMux`（`rxInFlight` FIFO）、O(R) 端口区间匹配、`share_port` 劫持 + cookie 校验 `SOCK_DESTROY`、2-block SACK、按需 Timestamps 与双向 `close_notify` + 四次挥手 `FIN` |
| `internal/crypto` | AEAD 会话加解密（`v2` 类型复用信封：流 / 数据报 / 数据报 FEC）、PQ **X25519MLKEM768** TLS 1.3 握手、`cipher: auto`、8128 防重放及真站 `ServerHello` 采样 |
| `internal/tunnel` | KCP/可靠流双模式、`auto_tune` + 突发令牌桶深度估计、动态 `StreamFEC`、原生零队头阻塞数据报 + Full-Cone NAT、4 档包长丢包窗整形、平滑端口跳跃与 `auto-stripe` |
| `internal/vless` | VLESS 入站服务端（TCP + 原生 UDP）与 TCP 端口转发（`forward`） |
| `internal/httpproxy` | HTTP/HTTPS（`CONNECT`）代理入站 |
| `internal/socks5` | SOCKS5 代理入站（TCP + 原生 UDP） |
| `internal/clash` | Clash `/clash.yaml`、`/merge.yaml`、`/proxies.yaml` 与实时 `/status.json` 遥测 |
| `internal/stats` | 运行期吞吐、重传、FEC 与连接统计 |

---

## 核心技术详解

### 1. 双栈有状态 Fake-TCP、L3/L4 深度拟真与优雅关闭（`v2.0.0`）
> **重大协议变更（`v2.0.0`）**：`v2.0.0` 已**彻底移除**旧版 `v1.x` 握手、旧版无 v2 封装记录格式、`KFIN`、旧版多流 `ctrlOp*` 控制帧及 14 字节 OOB v1 丢包报告。`v2.0.0` 仅与 `v2.0.0+` 对端互通，不支持旧版本客户端或服务端。

- **拟真三次握手与协议栈画像**：完整模拟 IPv4/IPv6 标准 TCP 三次握手（`SYN` / `SYN-ACK` / `ACK`），对齐真实浏览器/OS 初始接收窗口、本机网卡与内核 `MSS` 钳制、`SACKPerm`、`Window Scale=7` 以及按需 **RFC 7323 Timestamps**（对齐 Safari 与 Linux 客户端/探测预期），并采用 RFC 1982 序列号回绕推进 `seq`/`ack`，不在 Fake-TCP 层引入冗余重传或队头阻塞。
- **L3/L4 伪装与性能双赢优化**：
  - **虚拟记录感知 `PSH`（保护接收端 GRO）**：虚拟多段 TLS 记录的头段与中间续传段**永不置 `PSH`**（即使批间隔 `>5ms`），仅小包、独立空闲首包与虚拟记录尾段置 `PSH`，大幅降低大包 `PSH%` 同时让接收端 Linux NIC GRO 完整合并 >60% 帧。
  - **平滑 OS TCP Window**：仅依据累计接收字节平滑自动调优增长与真实 `rxCh` 队列积压回退，移除逐包 `unread` 原子扣减（同时消除非真实窗口锯齿与 RX/TX 跨核 cache-line 争用）。
  - **RFC 2018 2-Block 去重 SACK 与防 Ghost ACK**：`tcpRxSeqTracker` 维护乱序区间以生成真实 RFC 2018 2-block 去重 SACK 选项且永不超前确认；周期发送 0B 纯 TCP ACK，同时通过无锁 `txInFlight` 保护在数据包在途期间跳过冗余纯 ACK，彻底消除 `backward_ACK` 与 `IP ID` 倒序。
  - **加密变长保活与双向 `close_notify` + 四次挥手 `FIN`**：空闲连接按随机 `[12s, 22s)` 间隔发送变长（`46..110B` 线长）加密 `v2` Keepalive Ping/Pong 记录；优雅关闭时发送精确 **`24B` `close_notify`**（`V2CloseNotifyLen = 24`，由单向 HP 密钥与 TCP `seq` 做 HMAC-SHA256 认证）并执行真实四次挥手 TCP `FIN`/`FIN-ACK`/`ACK`（取代旧版 `KFIN`），未认证明文 `FIN`/`RST` 仍保持静默丢弃。

### 2. 内核原生端口复用（`share_port`）、安全 `SOCK_DESTROY` 与单进程多端口（`listen_ports`）
- **端口复用（Linux `:443` 默认开启）**：通过 `internal/nfqueue` 纯 Go 零 CGO `NFQUEUE`（`fail-open bypass`）与 `conntrack mark`，使 `kot` 可与同端口 Caddy / Nginx / Xray 原生共存。未认证流量直接走内核协议栈到达宿主机服务；已认证握手由 `readLoop()` 捕获内核出站 `SYN-ACK`（兼容 `CHECKSUM_PARTIAL` 校验和卸载，并将 `synAckSeen` 竞态等待收敛至 `10ms`）学习 `isnS` 与 L2/L3 元组后透明接管。监听器重启期间主端口保持挂载于 `NFQUEUE`，慢速分片探测快通收紧至 `1180B / 150ms`。
  - **两阶段 Cookie 校验安全 `SOCK_DESTROY`（`v2.0.0`）**：`share_port` 劫持成功后，`internal/faketcp/sockdestroy_linux.go` 通过两阶段 Netlink 流程清理宿主机孤儿内核套接字：（1）先调用 `SOCK_DIAG_BY_FAMILY` 精确查询四元组、地址族并校验套接字处于可销毁的非 `TCP_LISTEN` 状态（`ESTABLISHED|SYN_RECV|FIN_WAIT1|FIN_WAIT2|CLOSE_WAIT`）；（2）携带精确 64-bit `idiag_cookie` 发起 `SOCK_DESTROY`。由于 Linux 精确 `SOCK_DESTROY` 在无 cookie 时会回退匹配 `listening_hash`，严格绑定 cookie 从机制上彻底杜绝误杀同端口共存的 Caddy / Nginx / Xray 监听套接字。
  - **内核态 `nftables` 劫持集合**：`nftables` 模式下，`RenderSharePortMultiRules` 创建按监听地址收窄的动态超时集合 `hijack_v4` / `hijack_v6`（`size 65535; flags dynamic,timeout; timeout 5m;`），并在 `MarkShareHijack` 时同步写入集合与 `ct mark`。独立的 `SYN` `delete @hijack_*` 规则置于 `SYN ct mark set 0 accept` 之前（避免删除不存在条目触发 `NFT_BREAK` 跳过后续规则，使客户端临时端口复用无缝生效）。命中 `@hijack_*` 的入站包在 `ct mark` / `fin|rst` / `queue` 前直接内核丢弃并刷新 `5m` TTL（消除 `conntrack` 过期引发的 `NFQUEUE` 风暴与内核 `FIN`/`RST` 泄漏），`filter_output` 亦同步丢弃命中 `@hijack_*` 的内核出站包。
  - **低版本内核自动回退（Linux `< 5.3`）**：当内核不支持动态超时集合时，`Manager.Apply()` 自动逐级回退：显式 `nftables` 从动态集合回退至旧版纯 `ct mark` `nftables`（Linux 3.13+）；`auto` 按 `nftables` 动态集合 → 旧版纯 `ct mark` `nftables` → `iptables`/`ip6tables` 依次降级。
- **单进程多端口自动分流（`listen_ports`）**：Linux 服务端启动时调用 `detectKernelTCPListeners` 扫描 `/proc/net/tcp` 与 `/proc/net/tcp6`，自动将已存在 TCP 监听器的端口划入 `SharePorts`（`NFQUEUE` 复用），空闲端口自动走独占 raw-table 防 `RST` 模式，并统一生成多端口 cBPF 过滤器、防火墙规则与会话索引。
- **多网卡出口绑定（`outbound_interface`）**：`internal/netbind` 将服务端出口 TCP/UDP、主动探测回落、TLS 指纹采样与公网 DNS 查询绑定至指定网卡（兼容以太网与三层 `wg0`/`tun0`，跳过回环与私网 DNS；Linux 使用 `SO_BINDTODEVICE` + 源 IP 绑定以同时兼容多默认路由 metric 与 `ip rule` 策略路由，macOS 使用 `IP_BOUND_IF`/`IPV6_BOUND_IF`，Windows 使用 `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）。

### 3. 后量子混合 TLS 1.3（`X25519MLKEM768`）、`v2` 封装与加密协商
- **真实后量子混合密钥交换（`v2.0.0`）**：采用 Go 标准库 `crypto/mlkem`（ML-KEM-768）结合临时 X25519（`X25519MLKEM768`，群组 `0x11ec`）：客户端发送真实的 `1216B`（`1184B` ML-KEM-768 封装公钥 + `32B` X25519）密钥共享，服务端返回真实的 `1120B`（`1088B` ML-KEM-768 密文 + `32B` X25519）密钥共享；两路共享秘密共同经 HKDF-SHA256（`kcp-tcp-v2-tls-keys`）派生具备前向安全与抗量子特性的双向 AEAD 密钥、IV 与 HP 密钥。
- **AEAD 套件与防重放**：`cipher: auto` 在握手阶段自动协商双方支持的套件（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`），搭配 `AES(hpKey, AEADTag)` 头部保护与 RFC 6479 **8128 包** O(1) 防重放环形窗口。
- **可选 TLS 1.3 伪装（`tls.enabled`）**：示例配置与部署脚本默认 `tls.enabled: true`；客户端设为 `false` 时直接传输原生 Fake-TCP 加密帧（节省 4 字节记录开销）。`v2.0.0+` 服务端按握手首包自动识别 TLS 1.3 与原生帧（含 `share_port` `NFQUEUE`），仅控制独占端口主动探测回落行为时才需同步设置服务端 `tls.enabled`。开启时提供：
  - **现代后量子 `ClientHello` 指纹**（对齐 `utls` / Xray-core，差异化 RFC 8701 GREASE 选值，分 2 个受本机 MSS 约束的 TCP 段发送并由服务端有界乱序重组；PSK HMAC-SHA256 认证标签位于 32 字节 `SessionID`）：
    - **Chrome 155**（`chrome` / `HelloChrome_155` / `hellochrome_155`，JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`）：15 个加密套件（+ GREASE）、`ML-DSA-44/65/87`、`ALPS (0x44cd)`、`trust_anchors (0xca34)`、`GREASE ECH (0xfe0d)`，无 `padding (0x0015)`。
    - **Firefox 148**（`firefox` / `HelloFirefox_148` / `hellofirefox_148`，JA4 `t13d1715h2_5b57614c22b0_a54fffd0eb61`）：17 个加密套件、`X25519MLKEM768` + `X25519` + `P-256` 密钥共享、`delegated_credentials (0x0022)`、`record_size_limit (0x001c)`、`zlib/brotli/zstd` 证书压缩、`GREASE ECH (0xfe0d)`。
    - **Safari 26.3**（`safari` / `HelloSafari_26_3` / `hellosafari_26_3`，JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`）：20 个加密套件（+ GREASE）、`X25519MLKEM768` + 独立 `X25519`、`zlib` 证书压缩、RFC 7323 Timestamps。
  - **4-Record `ServerHello` 采样与主动探测预言机封堵**：支持按本机出口 IP 采样真实站点的 `ServerHello` 响应画像，返回符合 RFC 8446 的 4 记录 `ServerHello + CCS + EncryptedExtensions/Cert/CertVerify + Finished` 响应链（严格受本机网卡/内核 MSS 约束，支持防抖缓存重传含 `share_port`）。未认证探测与 `ClientHello` 重放保持完全一致的回落/透传行为（独占端口透明回落 `tls.fallback_addr`；`share_port` 直接透传至宿主机同端口服务），彻底封堵主动探测预言机。
  - **`v2` 记录封装、混合大包虚拟多段 TLS 与小包多记录合并**：
    - 每条 TLS Application Data 载荷均携带 1 字节 `v2` 封装头，支持小包随机填充（`1..48B`）、中等包（`[256, 1340]`）尾长抖动（`1..16B`，彻底抹平 `smux` `32KB` 固定余数尾包峰 `1206B`/`1214B`）以及变长（`46..110B`）保活 Ping/Pong。
    - 大包混合 KCP + `StreamFEC` 突发自动合并为虚拟多段 `17 03 03` TLS 记录（~5–16 KB 跨多 MTU 分片且保持逐包独立 AEAD 解密，零队头阻塞）；小包批量发送则将多条完整 TLS 1.3 记录合并至单 TCP 段（完整保留 `ackDupCount` 并在服务端按 TCP 段单次计账）。
  - **静默五元组轮换**：客户端槽位在空闲 `≥30s` 且连接存活 `15–20min` 后优雅轮换新五元组。

### 4. 混合 `auto_tune`、动态 FEC / Type-II RS-HARQ 与 `auto-stripe`
- **混合 `auto_tune`（`brutal` 模式下默认开启）**：按远端 IP 共享令牌桶与 KCP 准入桶，纯 ACK 帧零延迟直通，在 `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` 状态机中融合多套机制：
  - **BBRv2/v3**：`winMaxFilter` 三采样滑窗最大值滤波（发送 `10s` / 接收 `10min`）、微队列免砍半 `PROBE_RTT`（持续观测到近 `minRTT` 样本即跳过 `30s` `0.5×` 周期探底）、`600–1200ms` 快速路由跃升 `0.7×` 基线重定、短流突发速率记忆（`burstLearnedBps`，`5min` 半衰期）、RTT 节拍 `bbrStartup` 与应用受限（app-limited）`probeUp` 防误降速保护。
  - **PCC Vivace + `pacePhaseStats`**：基于接收端 OOB 物理丢包报告与 64 包滑窗 3-sigma 阶跃检测（`lossTracker`），按 `down/cruise/up` 分相位区分随机链路丢包与硬限速拥塞；平坦 RTT 过载时发起交付速率锚定 `ProbeDown`（`0.35–0.80×`）。
  - **WebRTC GCC Trendline 与低残余丢包 RTT 免疫**：`rttTrendEstimator`（8 样本 OLS 斜率）配合 `4s` 快速 `PROBE_RTT` 与 `3s` `drain-rtt-rebase` 区分基线 RTT 跃升与驻留队列；严格无丢包（`retrans < 1%`、`lossEWMA < 1.5%`、非 RTO、新鲜 OOB `< 2%`）用于 `auto_fec` 降冗，降速免疫 `losslessRate` 放宽至 KCP 残余丢包 `< 3%`、非 RTO、新鲜 OOB `< 15%`，跳过 `queue-bloat` / `rtt-bloat` / `standing-queue` 误降速，KCP BDP 发送窗口仅在 `lossEWMA >= 4%` 时才按 `2×minSRTT` 钳制（否则 `refSRTT` 最高放开至 `500ms`）。
  - **空闲防反弹、昼夜 Careful Resume 与静态回退**：`<30s` 短空闲保留已学上限，`≥30s` 长空闲以 `0.85×` 重启 `bbrStartup`；客户端 `fec-memory.json` 维护 **6 个 4 小时时段**跨天 EWMA 先验并结合 Safe Retreat 校验 RTT 偏差。`auto_tune: false` 时回退至静态 Brutal 公式并保留过载自保护。
  - **非对称硬限速器防护、高 RTT 稳定性与 `dead_link` 自愈（`v2.0.0`）**：
    - 针对非对称家宽上行（如 50M 上行 / 1000M 下行）彻底根治硬限速器退避失效与 95% FEC 死循环：仅在低速 `phaseDown` 证实随机丢包时才抬高 `overrunThresh`、`bbrStartup` `policer-overrun` 锚定真实交付（不被首 RTT 突发峰值覆盖）、超发瞬间立即压帽 FEC、允许锁定 `<25%` 的非对称 `knownWireCapBps`、`probeCruise` 严重过载逃逸与 `probeDown` FEC 压帽，并在 `idleResetStartup` 中保留已确认上限。
    - 已证实高随机丢包的 `extFEC` 链路抑制 `policer-knee` 误降速（`randomLossEst >= 12%`）；冷启动 `ext-FEC` 爬升期启用 `fecStartupSettling` 保护；`ext-down` 降冗引入抗震荡指数退避；高 RTT 自适应放宽 `varPad` 并扩容高 BDP 缓冲（`smux` `32 MiB` / `24 MiB`、`senderQueueCap 512`、`makeKCPBucket 768 KiB`）；隔离死管道 `LostSegs`，并在收到有效 ACK 恢复时自愈 KCP `dead_link`。
- **单流加密控制握手（`ctrlOpInitV2 = 0x06`，`v2.0.0`）与预热流（`0x04`）**：建连后将带宽协商、非对称上下行上限（`max_down_bandwidth_mbps` / `max_up_bandwidth_mbps`，分别受 `max_bandwidth_mbps` 及客户端顶层环境上限 `min(全局, 节点)` 钳制并按方向取 `min(server_tx, client_rx)` / `min(server_rx, client_tx)`）、能力位（`capStripeReinject`、`capWarmStream`、`capDynamicFEC`、`capExtFEC`、`capTailFEC`、`capHARQ`、`capStreamFEC`）、Careful Resume 先验与初始 FEC 记忆收敛至单条随机填充（`32..160B`）的 `CtrlMagic (0x03)` smux 控制流（配合随机 `9s–15s` smux 保活）。
- **滑动窗口 `StreamFEC`（`capStreamFEC = 0x40`）与 Type-II RS-HARQ**：
  - **Extended Cauchy + 滚动 XOR 编码**：非重叠区间采用 `O(1)` 滚动 XOR 累加（零伽罗瓦域乘法），重叠区间使用 Extended Cauchy（`GF(2⁸)`）配合 **缓存行分块单调用 SIMD 内核**（`gfCauchy{1,2,4}{GFNI,AVX2,SSSE3}` 与 32B/64B 零填充），`1-to-4` 融合核单次读源同时产出 4 个修复包；在尾包丢包率 `≥8%` 时于 `+22ms` 额外发射 1 包跨突发 Cauchy 尾校验。
  - **Gilbert-Elliott 条件突发丢包定容与首包双发**：`lossTracker.ConditionalBurstLoss()` 跟踪丢包后 3 包突发窗与 `4×16` 子窗峰值并融合进 `tailLossPermilleLocked`；有损多管道下 `<16 KiB` 新流首块（`seq=0`）自动在空闲兄弟管道冗余投递。
  - **零池化 64 槽平面解码器与元数据快筛**：`streamDecRingSlots = 64` 内联槽消除 `sync.Pool` 开销（接收热路径 `0 allocs/op`）；无缺包时快筛直接跳过矩阵/GF 运算（`23–61 ns/op`）。保留全部 64 槽解耦 `harqStart`/`harqLen`，零额外内存扩大 HARQ 覆盖 `2.3×–3×`。
  - **多指令集 GF(2⁸) 内核（纯 Go 零 CGO）**：运行期自动调度 `AVX2+GFNI`（`VGF2P8AFFINEQB`）、`AVX2`、`SSSE3`、`ARM64 NEON+EOR3`（`VEOR3`）、`NEON` 与纯 `Scalar`，按 CPU 能力选择窗口档位（`Scalar=24 / LowCPU=36 / Fast=44 / RS=40`）。
  - **统计定容与防震荡**：结合 3-sigma 阶跃检测与两比例相位检验（`lossTracker` + `pacePhaseStats`）、`MinFECParityForConfidence(conf=0.95)`、突发感知有效 `K`，并在 `ext-clean`、`clean-fast`、`cold-converge` 与 `stable` 全部 4 条降冗路径统一强制 **`4%` 纯 XOR 保护下限**（其中 `ext-clean` 仅在 `trueZeroLoss < 0.2%` 时才放行）及指数退避（连续 `600<<backoff` 干净包后才放行 `4% → 0%`）。
  - **256-bit RACK 自适应乱序窗口、18 字节 OWD v2 报告与被动 MSS/黑洞降钳**：`rxSeenWindow`（`rxMaxReorderDist = 240`）按 `clamp(0.75×minSRTT, 15ms, 80ms)` 等待乱序包并联动 `SetStreamFECHARQWaitMs`；18 字节 `lossReportOOB` 采用单调累积丢包计数（发送端同步防护乱序扣减导致的无符号下溢）并携带前向 KCP `ts` OWD 排队时延与 GCC 斜率，对仅反向 RTT 膨胀场景免除误拦截；Fake-TCP 被动记录对端 SYN/SYN-ACK `MSS`（`SafeKCPMTU`）并在连续 2 个零 ACK 重传窗口后触发 RFC 8899 黑洞钳制（`1200`）。
  - **Type-II RS-HARQ 支持**：保留 10 字节 OOB NACK `typeHARQParity` / `typeHARQTailParity` 补发机制，关闭 `StreamFEC` 时支持块 RS 分档（`0% → 10/3 → 20/8 → 20/12 → 40/x`，最高 `95%`）。
- **双向利用率与高 RTT 感知 `auto-stripe` 及 Express 交互快车道（`v2.0.0`）**：透明将单条 TCP 流拆分至 `N` 条独立 Fake-TCP + KCP 管道并避让高在途包数（`txMaxSN - rxUNA`）的卡顿管道。交互低流量保持 `1` 管道；`SRTT ≥ 100ms` 且 `cap ≥ 300 Mbps` 的大流量线路即使 `0%` 丢包也保持 `≥3` 管道；`liveRate ≥ 16 Mbps` 且低于方向上限 `55%` 时按 `{1,2,3,4,6,8}` 渐进扩管，并经 **`+15%` 边际收益验证**（无增益立即回退并锁 `60s` 上限）及 `90s` `shrinkHold`。`perPipeBDP` 与 `senderQueueCap` 仅按活跃传输会话数（`2s` 进度窗口）计算，避免空闲备用槽位稀释活跃窗口。并发大下载或大上传下进一步启用多层隔离与快速恢复：
  - **非阻塞后台扩管**：`slotDialerLoop` / `kickDialSlots` 异步建立备用 `auto-stripe` 槽位，避免扩管阻塞前台请求。
  - **对称 TX+RX `PeerBusyScore` 与主动预热 Express 交互快车道（`v2.0.0`）**：无锁对称上下行速率统计（`PeerTxBps`、`PeerRxBps`、`lastBulkTxNs`、`lastBulkRxNs`）使 `IsPeerStripeBulk` / `IsPeerBulk` / `PeerBusyScore` 同时精准识别饱和大下载与多管道大上传；大流出现时 `ClientPool` 主动预热专用 `expressSlot`，确保并发延迟探测与交互请求绕开繁忙大流 KCP 队列，维持近空载 RTT。
  - **每会话 KCP 节奏隔离、RFC 8382 共享瓶颈检测与 LAS 调度**：大流量会话 `interval` 钳制在 `clamp(avgSRTT/6, 15ms, 25ms)`，轻量或新建兄弟会话保持 `interval=10ms` 与 `ACKNoDelay(true)`；按兄弟管道 `OWD` 队列协方差（`r ≥ 0.65`）抑制无收益的带宽扩管并在试探初期保持恒定总速率（`NoteStripeProbe`）；`StripedConn` 采用 `100ms` 半衰期 LAS（`<64 KiB` 首程 `16 KiB` 小分片 + 更灵敏抢注），并区分 `FIN` / `RST`（`0xFFFFFFFF`，保留错误响应正文） / `ErrUnexpectedEOF` 截断检测，重组缓冲按消费速率与 `GOMEMLIMIT` 动态收放（`1–32 MiB`）。
  - **ECF/BLEST 路径感知调度、抗离群 SRTT、多端口寻优与断流立即止损**：`PacedPacketConn` 暴露无锁单管遥测（`PeerPipeMetrics`：`InFlight`、`SRTTMs`、`DelivBps`、`LossRate`、`Stalled`），`StripedConn` 在交互首程按 MinRTT 选路、大流阶段按 **ECF（Earliest Completion First）** 估算预计送达时间，并配合 **BLEST 队头阻塞护栏**避免将分片倾倒至慢速高损 ECMP 管道；多会话 `avgSRTT` 自动剔除慢性慢腿离群值（`> 1.75×min + 40ms`）防止单条劣化路径误触发整机 `queue-bloat`；`ClientPool` 持续监控各槽位 RTT/丢包并优雅排水轮换慢性劣化槽位（`> 1.75×best + 50ms` 或丢包高出 `8%` 持续 `≥12s`），同时支持可选 `server_ports`（如 `["40443"]` 或 `["40443-40450"]`）做 EWMA 多端口质量寻优与失败退避；客户端未发有序 `FIN` 直接 `Close()` 时，服务端 `StripedConn` 立即上报 `ErrStreamReset` 并中止发送，杜绝中断下载后的僵尸流量泄漏。
  - **死管快速探测、摘除、回收与 `stripeHub` 孤儿流 RST**：融合已认证收包时间戳（`ClientConn.LastRxNano`、`ServerConn.PeerLastAuthRxNano`）与 KCP `SessionTelemetry`（`DeadLink`、`MaxXmit`）。客户端连接池在 `3s` 无认证收包（且满足 `DeadLink` 或 `InFlight > 0 && MaxXmit >= 5`）时摘除卡顿槽位，并按 `2s` 周期在 `12s`（`DeadLink` 或 `MaxXmit >= 10`）或静默 `50s` 后关闭重拨；服务端按 `3s` 周期在 `12s`（`DeadLink` 或 `MaxXmit >= 12`）或静默 `35s` 后调用 `ClosePeer` 回收。`stripeHub` 将孤儿流 TTL 缩短至 `5s`，关闭前向已到达管道发送 8 字节 `stripeChunkRST`（`0xFFFFFFFF`），使 `StripedConn.Read` 及时返回 `ErrStreamReset`。

### 5. 域名节点、定时 DNS 热切换与多节点 Clash 网关
- 客户端 `server_addr` 支持纯域名/裸 IP（默认 `:443`）、`域名:端口`、`IPv4:端口` 与 `[IPv6]:端口`。
- 域名节点按 `dns_refresh_interval`（默认 `60s`）后台探测（多 IP 轮询防抖 + 临时失败保持）；解析 IP 变更时无需重启进程，自动热切换共享 `RawLink` BPF 规则、防火墙规则、连接池及 Clash Provider 的 `IP-CIDR`/`IP-CIDR6` 防环路规则。
- 单进程支持聚合多节点（`endpoints[]`）及 VLESS、HTTP、SOCKS5、TCP 转发入站，并暴露 `/clash.yaml`、`/merge.yaml`、`/proxies.yaml`。

### 6. 零分配管线与多平台后端
- **零分配发包池、256-bit `VAES+VPCLMULQDQ` AES-GCM、严格 FIFO `rxInFlight` 与 Linux `sendmmsg`/GRO**：预留 54 字节 L2/L3/L4 头部空间的 `[1600]byte` 对象池配合 256-bit `VAES+VPCLMULQDQ` AES-GCM 与 8 块批量 `VAES` HP 掩码（带初始化自检回退）、AVX2 `TCPChecksum`（`sumBytesAVX2`）、32768-bit `segmentHeap` 零分配位图；`ServerConn` 与 `ClientMux` 均在收包小包内联快路径上通过 `rxInFlight` 保证严格 FIFO 顺序，并复用粗粒度 RX 时间戳（`coarseNowNs`，每 32 包刷新）消除高频 `time.Now()` 开销；Linux TX 默认采用 `SYS_SENDMMSG` 批量发送（64 帧/次）以保障逐包 Brutal/BBR 节奏控制及虚拟网卡兼容性，也可通过 `KCP_ENABLE_GSO=1` 按需开启 `PACKET_VNET_HDR` TCP GSO；RX 环形缓冲扩容至完整 `64 KiB` 并由 `SplitCoalescedFrames` 按流保序拆帧（零队头阻塞）。
- **纯 Go 零 CGO Linux 后端（`CGO_ENABLED=0`）**：原生 `AF_PACKET` + 内核 cBPF，兼容低版本 glibc（`<2.32`）/ Alpine 与 `linux/arm64`。
- **Windows Npcap 后端**：编译期零 CGO，运行时通过 `syscall.NewLazyDLL` 动态加载 `wpcap.dll`，自动跳过 TUN/Wintun 虚拟网卡。
- **macOS `bpf(4)` + `pf` 后端（已在 Apple Silicon 真机验证）**：零 CGO 交叉编译，使用 `/dev/bpfN` 与 `com.apple/kot` `pf` anchor（客户端模式，需 root/`sudo`）。

### 7. 多传输层无特权栈、自治入站、原生数据报、包长整形与平滑端口跳跃（`v3.0.0`）
- **三层传输与 Happy Eyeballs v3**：`pkg/transport` 统一抽象 `PacketSession` / `ServerPacketConn` / `StreamSession`。`transport: auto` 先执行非侵入 `ProbeRawPrivilege()`：有特权优先走 Tier-1 Fake-TCP（支持 Linux L2 `AF_PACKET`、L3 `ppp0`/`tun0`/`wg0`、Windows 动态 `WinDivert.dll` / Npcap、macOS `/dev/bpf`）；无特权时自动跳过防火墙与 `rawlink`，直接错峰竞速 Tier-2 `udp-h3masq` 与 Tier-3 `xhttp`（`180ms` 错峰、5 分钟粘性缓存、失败秒级切换）。
- **真实 RFC 9000/9001 QUIC v1 `udpmasq` 与 `xhttp`**：`udpmasq`（`kot-udp-v3-*`）输出完全符合 RFC 9001 的 QUIC v1 Initial 报文（Wireshark/`tshark 4.4.19` 可自动解密），携带 `QUICChrome_146` / `Firefox 148` / `Safari 26.3` TLS 1.3 `ClientHello`、`X25519MLKEM768 (0x11ec)`、`ALPN=h3` 及 Chrome 146 QTP（`0x3127`、`0x3128="10AF"`、`0x0011`、`0x0020=65536`、GREASE），配合 Server Initial `ACK` + `ServerHello`、Handshake 报文及 AES-128-ECB HP 保护的 1-RTT Short Header（首字节均匀分布在 `0x40..0x7F` 且保留未掩码 DCID 支持零断流 `HopPort`）。未认证数据包透传至 `udp.masquerade_addr`，且当 `listen_ports` 含被占用端口（如 Caddy HTTP/3 占用 UDP `:443`）时自动跳过并正常绑定其余端口（如 `:40443`）。`xhttp`（`kot-xhttp-v1-*`、`X-Request-Token`）使用分离 `GET`/`POST` HTTP/2+TLS（`h2` ALPN）流并自动跳过 KCP/FEC 直跑 `smux`；开启 `xhttp.cf_dynamic` 后自动切换为 `packet-up` 模式（`GET ?m=p` + 带 `Content-Length` 的流水线 `POST ?seq=<n>`），支持密钥混淆 8 位十六进制子域、紧凑 base64url HMAC 边缘认证、优选 IP TCP+TLS 竞速锁定及多域名 `429` 额度故障转移（详见 [Cloudflare 泛域名动态解析](cloudflare-xhttp.zh-CN.md)）。
- **原生零队头阻塞 UDP 与 RTT 感知包长整形**：`FrameKindDatagram` / `FrameKindDatagramFEC` 绕过 KCP ARQ 与 `smux` 直接共享 Brutal/BBR 令牌桶，配合 6B 分片重组（2s TTL / 256 槽）、`<= 8ms` 微窗不阻塞前向 XOR FEC 与会话级 RFC 4787 Full-Cone NAT；4 档线长桶（`[64..384]`..`[1101..1460]`）采用交错探测、RTT 动态超时及拥塞护栏（`linkRawLoss < 0.25`、`max(45ms, baseRTT/2)`），避免高拥塞公网误钳制 `kcp.mtu`。
- **O(1) 端口区间与平滑端口跳跃**：区间合并后直接编译为 cBPF `JGE`/`JGT` 与防火墙区间规则（`udpmasq` 确定性采样绑定最多 64 端口），客户端支持时间/流量双触发原地 `HopPort`（UDP）与先建后拆排空（Fake-TCP）。

---

## 参考的开源协议与研究

| 协议 / 项目 / RFC | 吸收或改进的核心机制 | 主要模块 |
| :--- | :--- | :--- |
| **[KCP](https://github.com/xtaci/kcp-go)** 与 **[smux](https://github.com/xtaci/smux)** | 低延迟可靠 ARQ（`fast2`/`fast3`/`brutal`）与多路复用 | `third_party/kcp-go`, `internal/tunnel` |
| **Tetrys（RFC 9407）** | 在线滑动窗口纠删编码与增量矩阵消元 | `third_party/kcp-go/stream_fec.go` |
| **[Tsubasa](https://github.com/AFK-in-RL/tsubasa)** | 仅思路参考，无代码关联（滚动 XOR / Cauchy 滑窗编码、低 CPU 自适应定容与多端口/分路质量选路思想） | `third_party/kcp-go/stream_fec.go`, `internal/tunnel/{brutal,client}.go` |
| **MPTCP（RFC 8684）、ECF（CoNEXT '17）与 BLEST（IFIP '16）** | 单管预计完成时间调度、交互首程 MinRTT 优选与异构 RTT 队头阻塞规避 | `internal/tunnel/stripe.go`, `internal/tunnel/brutal.go` |
| **Happy Eyeballs v2（RFC 8305）** | `server_ports` 多端口 EWMA 质量寻优、失败指数退避与慢性劣化槽位平滑轮换 | `internal/tunnel/client.go`, `internal/config/config.go` |
| **WebRTC FlexFEC/ULPFEC & Tambur（NSDI '23）** | 突发感知有效窗口与二项置信度最小冗余求解 | `third_party/kcp-go/fec.go`, `internal/tunnel/brutal.go` |
| **[`klauspost/reedsolomon`](https://github.com/klauspost/reedsolomon)** | GF(2⁸) 分表 SIMD 加速与旧版块 RS 分档（`10/3`..`40/x`） | `third_party/kcp-go/gf256*.{go,s}`, `fec.go` |
| **TCP RACK-TLP（RFC 8985）** | 基于时间的自适应乱序等待窗口（256-bit `rxSeenWindow`，`15–80ms`） | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **QUIC（RFC 9002）与 DPLPMTUD（RFC 8899）** | 丢包窗口控速保护与零 ACK 黑洞 MTU 钳制（`1200`） | `internal/tunnel/brutal.go`, `internal/faketcp/` |
| **BBRv2/v3 与 IETF Careful Resume** | `Startup/Drain/ProbeBW/ProbeRTT`、`winMaxFilter` 与昼夜先验校验 | `internal/tunnel/brutal.go`, `loss_est.go` |
| **PCC Vivace（NSDI '18）** | 分相位效用探测（`pacePhaseStats`：两比例相位检验） | `internal/tunnel/loss_est.go` |
| **WebRTC GCC 与 LEDBAT++（RFC 6817）** | Trendline OLS 斜率与单向时延基线交叉校验（`lossReportOOB`） | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **[Hysteria Brutal](https://v2.hysteria.network/)** | 丢包补偿线速令牌桶平滑与纯 ACK 零延迟直通 | `internal/tunnel/brutal.go` |
| **uTLS / Xray-core 与 VLESS** | 后量子 TLS 1.3 `X25519MLKEM768` 指纹（Chrome/Firefox/Safari）与 VLESS 入站 | `internal/crypto/tls_camouflage.go`, `internal/vless/` |
| **RFC 2018 / RFC 7323 / RFC 8446** | 2-block 去重 SACK、按需 TCP Timestamps、4-record TLS 1.3 ServerHello 与 `close_notify` | `internal/faketcp/stack.go`, `internal/crypto/` |
| **RFC 6479 / RFC 1982 / RFC 1071** | O(1) 8128 包防重放位图、序列号回绕与增量校验和 | `internal/crypto/`, `internal/faketcp/`, `internal/packet/` |

---

## 从源码编译

> 仓库内置 `third_party/kcp-go`（已在 `go.mod` 中通过 `replace` 指向），无需额外拉取补丁依赖。Linux、Windows 与 macOS 构建均为**纯 Go 零 CGO 静态二进制**（`Makefile` 默认目标），并提供面向软路由的 `-tags lite` 精简版（裁剪内置 gVisor TUN，保留零拷贝 Linux TProxy）；旧版 CGO `fastcgo`/`libpcap`（`-tags pcap`）已彻底移除。

```bash
git clone https://github.com/filefox/kot.git && cd kot

# 1. 默认构建 / 全平台零 CGO 静态交叉编译（推荐）
make build          # 当前平台完整静态版（linux/amd64 约 15.6 MiB）
make build-all      # linux/{amd64,arm64,armv7,mipsle} + windows/amd64 + darwin/arm64

# 2. 嵌入式/软路由 lite 构建（裁剪 gVisor TUN，保留 TProxy + Mixed + DNS + 规则路由）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags lite -trimpath -ldflags="-s -w" -o kot-lite ./cmd/kot     # 约 13.3 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lite -trimpath -ldflags="-s -w" -o kot-arm64-lite ./cmd/kot # 约 11.4 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -tags lite -trimpath -ldflags="-s -w" -o kot-armv7-lite ./cmd/kot # 约 11.8 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags lite -trimpath -ldflags="-s -w" -o kot-mipsle-lite ./cmd/kot # 约 13.5 MiB

# 2. 手动零 CGO 静态编译示例
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kot ./cmd/kot
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kot-linux-arm64 ./cmd/kot
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kot.exe ./cmd/kot
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kot-darwin-arm64 ./cmd/kot

# 运行全量测试与竞争检测
go test -race ./...
```
