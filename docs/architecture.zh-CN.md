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
  混合 auto_tune + 自适应 FEC（RACK + OWD v2 + 按 IP 共享桶 + 纯 ACK 零延迟直通）
        │                                                          ▲
        ▼                                                          │
  AEAD（auto: AES-128/256-GCM / ChaCha20）+ AES-HP + 8128 防重放 + 可选 TLS 1.3 伪装
        │                                                          ▲
        ▼                                                          │
  双栈有状态 Fake-TCP（IPv4/IPv6、KFIN、ClientMux / 多端口分流）
        │ (Eth + IPv4/IPv6 + TCP 二层帧)                           ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET / bpf(4) ◄═ 公网 ═► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh / pf 防 RST)      (+ NFQUEUE share_port / listen_ports 自动分流
                                                    + nftables / iptables)
```

---

## 代码模块布局

| 路径 | 职责 |
| :--- | :--- |
| `cmd/kcp-over-tcp` | CLI 入口、多端口监听器自动分流（`listen_ports`）、DNS 热切换调度、防火墙管理与版本信息 |
| `internal/config` | YAML 配置解析、默认值、域名/IPv4/IPv6 `server_addr` 解析、`listen_ports` 与参数校验 |
| `internal/rawlink` | 多平台二层收发后端（`fastcgo` libpcap、`AF_PACKET`、`wpcap.dll`、`/dev/bpf`）、cBPF 过滤、`SYS_SENDMMSG` 与路由/MAC 发现 |
| `internal/nfqueue` | Linux 纯 Go 零 CGO `NFQUEUE`（`fail-open bypass`）与 `conntrack mark` 端口复用收发 |
| `internal/firewall` | `nftables` / `iptables` / `netsh` / `pf` 防 `RST`、`share_port` 内核态 `hijack_v4`/`hijack_v6` 动态超时集合与低版本 Linux（`< 5.3`）三级回退链（`nftables` 动态集合 → 旧版纯 `ct mark` `nftables` → `iptables`） |
| `internal/netbind` | 跨平台服务端 `outbound_interface` 出口绑定（覆盖 TCP/UDP、探测回落、TLS 指纹采样与 DNS 查询；Linux `SO_BINDTODEVICE` + 源 IP 绑定，macOS `IP_BOUND_IF`，Windows `IP_UNICAST_IF`） |
| `internal/packet` | 以太网/IPv4/IPv6/TCP 帧编解码、RFC 1071 增量校验和与 AVX2 `TCPChecksum`（`sumBytesAVX2`） |
| `internal/faketcp` | 双栈有状态 Fake-TCP 连接、`ClientMux`、多端口服务端分流、共享端口 `SYN-ACK` 劫持、主动探测回落与 `KFIN` |
| `internal/crypto` | AEAD 会话加解密、`cipher: auto` 协商、256-bit `VAES+VPCLMULQDQ` AES-GCM 与 8 块批量 `VAES` HP、8128 包防重放与 TLS 1.3 伪装/探测解析 |
| `internal/tunnel` | KCP 会话管理、混合 `auto_tune`、动态 FEC / Type-II RS-HARQ、`auto-stripe`、控制帧 `CtrlMagic (0x03)` 与昼夜 `fec-memory.json` |
| `internal/vless` | VLESS 入站服务端与 TCP 端口转发（`forward`） |
| `internal/httpproxy` | HTTP/HTTPS（`CONNECT`）代理入站 |
| `internal/socks5` | SOCKS5 代理入站（TCP/UDP） |
| `internal/clash` | Clash `/clash.yaml`、`/merge.yaml`、`/proxies.yaml` 订阅与防环路规则生成 |
| `internal/fastcgo` | `linux/amd64` 汇编 Trampoline（零 `//go:linkname`） |
| `internal/stats` | 运行期吞吐、重传、FEC 与连接统计 |

---

## 核心技术详解

### 1. 双栈有状态 Fake-TCP 与认证优雅关闭（`KFIN`）
- 完整模拟 IPv4/IPv6 标准 TCP 三次握手（`SYN` / `SYN-ACK` / `ACK`，携带 `MSS=1460`、`SACKPerm`、`Window Scale=7`），采用 RFC 1982 序列号回绕推进 `seq`/`ack`，不在 Fake-TCP 层引入冗余重传或队头阻塞。
- **L3/L4 拟真与 `KFIN`**：动态 `PSH`（满 MTU 突发仅打纯 `ACK`，小包或间隔 `>2ms` 置 `PSH|ACK`）、自然波动 TCP 接收窗口（`62000–65535`）、随机化初始 `IP ID`（含 `SYN-ACK`）与抖动 NAT 保活（`0.75×–1.50×`）；退出时发送 AEAD 认证的优雅关闭帧（`KFIN`）即时回收服务端会话，未认证的明文 `FIN`/`RST` 仍保持静默丢弃。

### 2. 内核原生端口复用（`share_port`）与单进程多端口（`listen_ports`）
- **端口复用（Linux `:443` 默认开启）**：通过 `internal/nfqueue` 纯 Go 零 CGO `NFQUEUE`（`fail-open bypass`）与 `conntrack mark`，使 `kcp-over-tcp` 可与同端口 Caddy / Nginx / Xray 原生共存。未认证流量直接走内核协议栈到达宿主机服务；已认证握手由 `readLoop()` 捕获内核出站 `SYN-ACK`（兼容 `CHECKSUM_PARTIAL` 校验和卸载）学习 `isnS` 与 L2/L3 元组后透明接管。
  - **内核态 `nftables` 劫持集合（`v1.7.2`）**：`nftables` 模式下，`RenderSharePortMultiRules` 创建按监听地址收窄的动态超时集合 `hijack_v4` / `hijack_v6`（`size 65535; flags dynamic,timeout; timeout 5m;`），并在 `MarkShareHijack` 时同步写入集合与 `ct mark`。独立的 `SYN` `delete @hijack_*` 规则置于 `SYN ct mark set 0 accept` 之前（避免删除不存在条目触发 `NFT_BREAK` 跳过后续规则，使客户端临时端口复用及旧版客户端平滑重连无需手动清理防火墙）。命中 `@hijack_*` 的入站包在 `ct mark` / `fin|rst` / `queue` 前直接内核丢弃并刷新 `5m` TTL（消除 `conntrack` 过期引发的 `NFQUEUE` 风暴与内核 `FIN`/`RST` 泄漏），`filter_output` 亦同步丢弃命中 `@hijack_*` 的内核出站包。
  - **低版本内核自动回退（Linux `< 5.3`）**：当内核不支持动态超时集合时，`Manager.Apply()` 自动逐级回退：显式 `nftables` 从动态集合回退至旧版纯 `ct mark` `nftables`（Linux 3.13+）；`auto` 按 `nftables` 动态集合 → 旧版纯 `ct mark` `nftables` → `iptables`/`ip6tables` 依次降级。
- **单进程多端口自动分流（`listen_ports`）**：Linux 服务端启动时调用 `detectKernelTCPListeners` 扫描 `/proc/net/tcp` 与 `/proc/net/tcp6`，自动将已存在 TCP 监听器的端口划入 `SharePorts`（`NFQUEUE` 复用），空闲端口自动走独占 raw-table 防 `RST` 模式，并统一生成多端口 cBPF 过滤器、防火墙规则与会话索引。
- **多网卡出口绑定（`outbound_interface`）**：`internal/netbind` 将服务端出口 TCP/UDP、主动探测回落、TLS 指纹采样与公网 DNS 查询绑定至指定网卡（兼容以太网与三层 `wg0`/`tun0`，跳过回环与私网 DNS；Linux 使用 `SO_BINDTODEVICE` + 源 IP 绑定以同时兼容多默认路由 metric 与 `ip rule` 策略路由，macOS 使用 `IP_BOUND_IF`/`IPV6_BOUND_IF`，Windows 使用 `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）。

### 3. 加密算法协商与可选 TLS 1.3 伪装（`tls.enabled`）
- **AEAD 套件与防重放**：`cipher: auto` 在握手阶段自动协商双方支持的套件（`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`），搭配 `AES-256(hpKey, AEADTag)` 头部保护与 RFC 6479 **8128 包** O(1) 防重放环形窗口。
- **可选 TLS 1.3 伪装**：示例配置与部署脚本默认 `tls.enabled: true`；客户端设为 `false` 时直接传输原生 Fake-TCP 加密帧（节省 4 字节记录开销）。`v1.7.2+` 服务端按握手首包自动识别 TLS 1.3 与原生帧，仅在兼容旧版服务端或控制独占端口探测回落行为时才需同步设置服务端 `tls.enabled`。开启时提供：
  - **现代后量子 `ClientHello` 指纹**（对齐 `utls` / Xray-core，均在 `X25519` 前携带 `X25519MLKEM768 (0x11ec)`，分 2 个 TCP 段发送并由服务端有界乱序重组；临时 X25519 公钥位于 `key_share`，PSK HMAC-SHA256 认证标签位于 32 字节 `SessionID`）：
    - **Chrome 155**（`chrome` / `HelloChrome_155` / `hellochrome_155`，JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`）：15 个加密套件（+ GREASE）、`ML-DSA-44/65/87`、`ALPS (0x44cd)`、`trust_anchors (0xca34)`、`GREASE ECH (0xfe0d)`，无 `padding (0x0015)`。
    - **Firefox 148**（`firefox` / `HelloFirefox_148` / `hellofirefox_148`，JA4 `t13d1715h2_5b57614c22b0_a54fffd0eb61`）：17 个加密套件、`X25519MLKEM768` 复用 `X25519` + `P-256` 密钥共享、`delegated_credentials (0x0022)`、`record_size_limit (0x001c)`、`zlib/brotli/zstd` 证书压缩、`GREASE ECH (0xfe0d)`。
    - **Safari 26.3**（`safari` / `HelloSafari_26_3` / `hellosafari_26_3`，JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`）：20 个加密套件（+ GREASE）、`X25519MLKEM768` + 独立 `X25519`、`zlib` 证书压缩。
  - **1-RTT 鉴权与探测回落**：服务端返回 ~2.9–4.1 KB 的 3 段 `ServerHello + CCS + 加密证书链`（首段自包含认证，保持 1-RTT 零额外延迟）。未认证探测在独占端口下透明回落至 `tls.fallback_addr`（默认 `tls.server_names[0]:443`，设 `"none"` 可关闭）；在 `share_port` 模式下直接透传至宿主机同端口真实服务。
  - **虚拟多段 `17 03 03` TLS Application Data 记录**：大包突发（`≥1000B`）时每 8–10 包声明一个 ~11–14.6 KB 记录头，后续包省略 5B 记录头且保持逐包独立 AEAD 解密（零队头阻塞，并延长等长 GSO 分段）。
  - **服务端双模自动识别与静默五元组轮换**：服务端按握手首包自动兼容 TLS 1.3 伪装与原生帧（含 `share_port` `NFQUEUE` 放行），无需双端严格一致；客户端槽位在空闲 `≥30s` 且连接存活 `15–20min` 后优雅轮换新五元组。

### 4. 混合 `auto_tune`、动态 FEC / Type-II RS-HARQ 与 `auto-stripe`
- **混合 `auto_tune`（`brutal` 模式下默认开启）**：按远端 IP 共享令牌桶与 KCP 准入桶，纯 ACK 帧零延迟直通，在 `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` 状态机中融合多套机制：
  - **BBRv2/v3**：`winMaxFilter` 三采样滑窗最大值滤波（发送 `10s` / 接收 `10min`）、微队列免砍半 `PROBE_RTT`（持续观测到近 `minRTT` 样本即跳过 `30s` `0.5×` 周期探底）、`600–1200ms` 快速路由跃升 `0.7×` 基线重定、短流突发速率记忆（`burstLearnedBps`，`5min` 半衰期）、RTT 节拍 `bbrStartup` 与应用受限（app-limited）`probeUp` 防误降速保护。
  - **PCC Vivace + `phaseFate`**：基于接收端 OOB 物理丢包报告与 64 包滑窗 3-sigma 阶跃检测（`lossTracker`），按 `down/cruise/up` 分相位区分随机链路丢包与硬限速拥塞；平坦 RTT 过载时发起交付速率锚定 `ProbeDown`（`0.35–0.80×`）。
  - **WebRTC GCC Trendline 与低残余丢包 RTT 免疫**：`rttTrendEstimator`（8 样本 OLS 斜率）配合 `4s` 快速 `PROBE_RTT` 与 `3s` `drain-rtt-rebase` 区分基线 RTT 跃升与驻留队列；严格无丢包（`retrans < 1%`、`lossEWMA < 1.5%`、非 RTO、新鲜 OOB `< 2%`）用于 `auto_fec` 降冗，降速免疫 `losslessRate` 放宽至 KCP 残余丢包 `< 3%`、非 RTO、新鲜 OOB `< 15%`，跳过 `queue-bloat` / `rtt-bloat` / `standing-queue` 误降速，KCP BDP 发送窗口仅在 `lossEWMA >= 4%` 时才按 `2×minSRTT` 钳制（否则 `refSRTT` 最高放开至 `500ms`）。
  - **空闲防反弹、昼夜 Careful Resume 与静态回退**：`<30s` 短空闲保留已学上限，`≥30s` 长空闲以 `0.85×` 重启 `bbrStartup`；客户端 `fec-memory.json` 维护 **6 个 4 小时时段**跨天 EWMA 先验并结合 Safe Retreat 校验 RTT 偏差。`auto_tune: false` 时回退至静态 Brutal 公式并保留过载自保护。
  - **连续测速与极端高丢包稳定性（`v1.7.2`）**：在已证实高随机丢包的 `extFEC` 链路上抑制 `policer-knee` 误降速（`randomLossEst >= 12%` 且 `peerRawLoss < randomLossEst + 15%`），允许 `fecCovered && !rtoDominated` 保持巡航；当近期 `burstLearnedBps` 高于瞬时瓶颈（`>1.35×`，`5m` 窗口）时阻止瞬时 `>=35%` 物理丢包风暴钉死 `knownWireCapBps`；新增 `idleResetStartup`、`lastFECDownAt` 与 6 窗口 `500ms` `mtu-blackhole` 防护，并在存在健康兄弟管道时将死/卡顿会话的 `LostSegs` 与宿主级 `deltaLost` 隔离。
  - **`v1.7.3` 高 RTT / 冷启动优化**：新增冷启动 `ext-FEC` 爬升期 `fecStartupSettling` 保护，防止高丢包冷启动时过早退出 `bbrStartup`；`ext-down` 降冗引入抗震荡指数退避（冷却时间与连续干净窗口随回退次数翻倍，单步上限收敛至 `10%`）；高 RTT 场景按 `minSRTT` 自适应放宽 `varPad` 容忍上限，在 `idleResetStartup` 下放行 `reverseOnlyRTT` 并将 `fromStartup` 抖动保底从 `0.25×` 抬升至 `0.50×`；扩容高 BDP 缓冲（`smux` `MaxReceiveBuffer 24→32 MiB` / `MaxStreamBuffer 12→24 MiB`、`senderQueueCap 256→512`、`makeKCPBucket 384→768 KiB`），`coldSnd` 初始窗口参考 `max(refRate, min(ceilingRef, 128 Mbps))`；`auto-stripe` 新增高 RTT 中带宽档位（`srtt ≥ 120ms`、`loss ≥ 15%/18%`）并将 `shrinkHold` 延长至 `90s`。
- **加密控制帧（`CtrlMagic 0x03`）与预热流（`WarmStreamMagic 0x04`）**：建连后在加密 smux 通道内协商 `bandwidth_mbps`、非对称上下行探测上限 `ctrlOpMaxBandwidth`（携带 `max_down_bandwidth_mbps` 与 `max_up_bandwidth_mbps`，分别受 `max_bandwidth_mbps` 及客户端顶层环境上限 `min(全局, 节点)` 钳制，并按方向取 `min(server_tx, client_rx)` / `min(server_rx, client_tx)`）、能力位（`capStripeReinject`、`capWarmStream`、`capDynamicFEC`、`capExtFEC`、`capTailFEC`、`capHARQ`、`capStreamFEC`）、Careful Resume 先验与初始 FEC 记忆。
- **滑动窗口 `StreamFEC`（`capStreamFEC = 0x40`，`v1.7.0`）与 RS-HARQ 回退**：
  - **Extended Cauchy + 滚动 XOR 编码**：非重叠区间采用 `O(1)` 滚动 XOR 累加（零伽罗瓦域乘法），重叠区间使用 Extended Cauchy（`GF(2⁸)`）配合 **缓存行分块单调用 SIMD 内核**（`gfCauchy{1,2,4}{GFNI,AVX2,SSSE3}` 与 32B/64B 零填充），`1-to-4` 融合核单次读源同时产出 4 个修复包；在尾包丢包率 `≥8%` 时于 `+22ms` 额外发射 1 包跨突发 Cauchy 尾校验。
  - **Gilbert-Elliott 条件突发丢包定容与首包双发**：`lossTracker.ConditionalBurstLoss()` 跟踪丢包后 3 包突发窗与 `4×16` 子窗峰值并融合进 `tailLossPermilleLocked`；有损多管道下 `<16 KiB` 新流首块（`seq=0`）自动在空闲兄弟管道冗余投递。
  - **零池化 64 槽平面解码器与元数据快筛**：`streamDecRingSlots = 64` 内联槽消除 `sync.Pool` 开销（接收热路径 `0 allocs/op`）；无缺包时快筛直接跳过矩阵/GF 运算（`23–61 ns/op`）。保留全部 64 槽解耦 `harqStart`/`harqLen`，零额外内存扩大 HARQ 覆盖 `2.3×–3×`。
  - **多指令集 GF(2⁸) 内核（纯 Go 零 CGO）**：运行期自动调度 `AVX2+GFNI`（`VGF2P8AFFINEQB`）、`AVX2`、`SSSE3`、`ARM64 NEON+EOR3`（`VEOR3`）、`NEON` 与纯 `Scalar`，按 CPU 能力选择窗口档位（`Scalar=24 / LowCPU=36 / Fast=44 / RS=40`）。
  - **统计定容与防震荡**：结合精确单侧二项/Fisher 检验（`lossTracker` + `phaseFate`）、Wilson 上界（`z=0.35`）+ `MinFECParityForResidual(targetResidual=0.020)`、突发感知有效 `K`，并在 `ext-clean`、`clean-fast`、`cold-converge` 与 `stable` 全部 4 条降冗路径统一强制 **`4%` 纯 XOR 保护下限**（其中 `ext-clean` 仅在 `trueZeroLoss < 0.2%` 时才放行）及指数退避（连续 `600<<backoff` 干净包后才放行 `4% → 0%`）。
  - **256-bit RACK 自适应乱序窗口、OWD v2 双向校验与被动 MSS/黑洞降钳**：`rxSeenWindow`（`rxMaxReorderDist = 240`）按 `clamp(0.75×minSRTT, 15ms, 80ms)` 等待乱序包并联动 `SetStreamFECHARQWaitMs`；向后兼容的 18 字节 `lossReportOOBV2` 采用单调累积丢包计数（发送端同步防护乱序扣减导致的无符号下溢）并携带前向 KCP `ts` OWD 排队时延与 GCC 斜率，对仅反向 RTT 膨胀场景免除误拦截；Fake-TCP 被动记录对端 SYN/SYN-ACK `MSS`（`SafeKCPMTU`）并在连续 2 个零 ACK 重传窗口后触发 RFC 8899 黑洞钳制（`1200`）。
  - **旧版回退与 Type-II RS-HARQ**：对旧版本节点自动回退块 RS 分档（`0% → 10/3 → 20/8 → 20/12 → 40/x`，最高 `95%`）与 14B OOB v1，保留 10 字节 OOB NACK `typeHARQParity` / `typeHARQTailParity` 补发机制。
- **带宽利用率与高 RTT 感知 `auto-stripe` 及并发低延迟隔离（`v1.7.1 / v1.7.2`）**：透明将单条 TCP 流拆分至 `N` 条独立 Fake-TCP + KCP 管道并避让高在途包数（`txMaxSN - rxUNA`）的卡顿管道。交互低流量保持 `1` 管道；`SRTT ≥ 100ms` 且 `cap ≥ 300 Mbps` 的大流量线路即使 `0%` 丢包也保持 `≥3` 管道；`liveRate ≥ 16 Mbps` 且低于 `max_bandwidth_mbps` 利用率 `55%` 时按 `{1,2,3,4,6,8}` 渐进扩管，并经 **`+15%` 边际收益验证**（无增益立即回退并锁 `60s` 上限）。`perPipeBDP` 与 `senderQueueCap` 仅按活跃传输会话数（`2s` 进度窗口）计算，避免空闲备用槽位稀释活跃窗口。并发大流量下进一步启用多层隔离与快速恢复：
  - **非阻塞后台扩管**：`slotDialerLoop` / `kickDialSlots` 异步建立备用 `auto-stripe` 槽位，避免扩管阻塞前台请求。
  - **双向 `PeerBusyScore` 与 Express 交互快车道**：服务端使用双向 `PeerBusyScore`（`txInFlight` + 无锁 `PeerRxBps`）评估管道繁忙度；启用 `auto-stripe` 时 `OpenStream` / `buildWarmEntry` 排除饱和大流量槽位，将新建或交互流导向空闲兄弟槽位。
  - **每会话 KCP 节奏隔离、RFC 8382 共享瓶颈检测与 LAS 调度**：大流量会话 `interval` 钳制在 `clamp(avgSRTT/6, 15ms, 25ms)`，轻量或新建兄弟会话保持 `interval=10ms` 与 `ACKNoDelay(true)`；按兄弟管道 `OWD` 队列协方差（`r ≥ 0.65`）抑制无收益的带宽扩管并在试探初期保持恒定总速率（`NoteStripeProbe`）；`StripedConn` 采用 `100ms` 半衰期 LAS（`<64 KiB` 首程 `16 KiB` 小分片 + 更灵敏抢注），并区分 `FIN` / `RST`（`0xFFFFFFFF`，保留错误响应正文） / `ErrUnexpectedEOF` 截断检测，重组缓冲按消费速率与 `GOMEMLIMIT` 动态收放（`1–32 MiB`）。
  - **死管快速探测、摘除、回收与 `stripeHub` 孤儿流 RST（`v1.7.2`）**：融合已认证收包时间戳（`ClientConn.LastRxNano`、`ServerConn.PeerLastAuthRxNano`）与 KCP `SessionTelemetry`（`DeadLink`、`MaxXmit`）。客户端连接池在 `3s` 无认证收包（且满足 `DeadLink` 或 `InFlight > 0 && MaxXmit >= 5`）时摘除卡顿槽位，并按 `2s` 周期在 `8s`（`DeadLink` 或 `MaxXmit >= 10`）或静默 `25s` 后关闭重拨；服务端按 `3s` 周期在 `12s`（`DeadLink` 或 `MaxXmit >= 12`）或静默 `35s` 后调用 `ClosePeer` 回收。`stripeHub` 将孤儿流 TTL 缩短至 `5s`，关闭前向已到达管道发送 8 字节 `stripeChunkRST`（`0xFFFFFFFF`），使 `StripedConn.Read` 及时返回 `ErrStreamReset`。

### 5. 域名节点、定时 DNS 热切换与多节点 Clash 网关
- 客户端 `server_addr` 支持纯域名/裸 IP（默认 `:443`）、`域名:端口`、`IPv4:端口` 与 `[IPv6]:端口`。
- 域名节点按 `dns_refresh_interval`（默认 `60s`）后台探测（多 IP 轮询防抖 + 临时失败保持）；解析 IP 变更时无需重启进程，自动热切换共享 `RawLink` BPF 规则、防火墙规则、连接池及 Clash Provider 的 `IP-CIDR`/`IP-CIDR6` 防环路规则。
- 单进程支持聚合多节点（`endpoints[]`）及 VLESS、HTTP、SOCKS5、TCP 转发入站，并暴露 `/clash.yaml`、`/merge.yaml`、`/proxies.yaml`。

### 6. 零分配管线与多平台后端
- **零分配发包池、256-bit `VAES+VPCLMULQDQ` AES-GCM 与 Linux `sendmmsg`/GRO**：预留 54 字节 L2/L3/L4 头部空间的 `[1600]byte` 对象池配合 256-bit `VAES+VPCLMULQDQ` AES-GCM 与 8 块批量 `VAES` HP 掩码（带初始化自检回退）、AVX2 `TCPChecksum`（`sumBytesAVX2`）、32768-bit `segmentHeap` 零分配位图；Linux TX 默认采用 `SYS_SENDMMSG` 批量发送（64 帧/次）以保障逐包 Brutal/BBR 节奏控制及虚拟网卡/旧版对端兼容性，也可通过 `KCP_ENABLE_GSO=1` 按需开启 `PACKET_VNET_HDR` TCP GSO；RX 环形缓冲扩容至完整 `64 KiB` 并由 `SplitCoalescedFrames` 按流保序拆帧（零队头阻塞，完全兼容旧版对端）。
- **`fastcgo` 汇编 Trampoline（`linux/amd64`，零 `//go:linkname`）**：将 `libpcap` CGO 调用耗时从 `24.06 ns/op` 降至 `3.16 ns/op`，空闲自动 `unix.Poll` 休眠。
- **纯 Go 零 CGO Linux 后端（`CGO_ENABLED=0`）**：原生 `AF_PACKET` + 内核 cBPF，兼容低版本 glibc（`<2.32`）/ Alpine 与 `linux/arm64`。
- **Windows Npcap 后端**：编译期零 CGO，运行时通过 `syscall.NewLazyDLL` 动态加载 `wpcap.dll`，自动跳过 TUN/Wintun 虚拟网卡。
- **macOS `bpf(4)` + `pf` 后端（Demo — 未经真机实测）**：零 CGO 交叉编译，使用 `/dev/bpfN` 与 `com.apple/kcp-over-tcp` `pf` anchor（仅客户端，需 `sudo`）。

---

## 参考的开源协议与研究

| 协议 / 项目 / RFC | 吸收或改进的核心机制 | 主要模块 |
| :--- | :--- | :--- |
| **[KCP](https://github.com/xtaci/kcp-go)** 与 **[smux](https://github.com/xtaci/smux)** | 低延迟可靠 ARQ（`fast2`/`fast3`/`brutal`）与多路复用 | `third_party/kcp-go`, `internal/tunnel` |
| **Tetrys（RFC 9407）** | 在线滑动窗口纠删编码与增量矩阵消元 | `third_party/kcp-go/stream_fec.go` |
| **[Tsubasa](https://github.com/AFK-in-RL/tsubasa)** | 滚动 XOR / Cauchy 滑窗编码与低 CPU 自适应思想 | `third_party/kcp-go/stream_fec.go`, `internal/tunnel/brutal.go` |
| **WebRTC FlexFEC/ULPFEC & Tambur（NSDI '23）** | 突发感知有效窗口与残余丢包率约束的最小冗余求解 | `third_party/kcp-go/fec.go`, `internal/tunnel/brutal.go` |
| **[`klauspost/reedsolomon`](https://github.com/klauspost/reedsolomon)** | GF(2⁸) 分表 SIMD 加速与旧版块 RS 分档（`10/3`..`40/x`） | `third_party/kcp-go/gf256*.{go,s}`, `fec.go` |
| **TCP RACK-TLP（RFC 8985）** | 基于时间的自适应乱序等待窗口（256-bit `rxSeenWindow`，`15–80ms`） | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **QUIC（RFC 9002）与 DPLPMTUD（RFC 8899）** | 丢包窗口控速保护与零 ACK 黑洞 MTU 钳制（`1200`） | `internal/tunnel/brutal.go`, `internal/faketcp/` |
| **BBRv2/v3 与 IETF Careful Resume** | `Startup/Drain/ProbeBW/ProbeRTT`、`winMaxFilter` 与昼夜先验校验 | `internal/tunnel/brutal.go`, `loss_est.go` |
| **PCC Vivace（NSDI '18）** | 分相位效用探测（`phaseFate`：精确二项与 Fisher 检验） | `internal/tunnel/loss_est.go` |
| **WebRTC GCC 与 LEDBAT++（RFC 6817）** | Trendline OLS 斜率与单向时延基线交叉校验（`lossReportOOBV2`） | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **[Hysteria Brutal](https://v2.hysteria.network/)** | 丢包补偿线速令牌桶平滑与纯 ACK 零延迟直通 | `internal/tunnel/brutal.go` |
| **uTLS / Xray-core 与 VLESS** | 后量子 TLS 1.3 `X25519MLKEM768` 指纹（Chrome/Firefox/Safari）与 VLESS 入站 | `internal/crypto/tls_camouflage.go`, `internal/vless/` |
| **RFC 6479 / RFC 1982 / RFC 1071** | O(1) 8128 包防重放位图、序列号回绕与增量校验和 | `internal/crypto/`, `internal/faketcp/`, `internal/packet/` |

---

## 从源码编译

> 仓库内置 `third_party/kcp-go`（已在 `go.mod` 中通过 `replace` 指向），无需额外拉取补丁依赖。可用 `-X main.version=v1.7.3 -X main.commit=<sha> -X main.buildDate=<rfc3339>` 注入版本信息。

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux amd64 高性能 fastcgo + libpcap 版（推荐，需 libpcap-dev 与 gcc）
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux amd64 / arm64 零 CGO 纯 Go 静态版（原生 AF_PACKET + 内核 cBPF）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-static ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-linux-arm64 ./cmd/kcp-over-tcp

# 3. Windows amd64 单文件版（零 CGO 交叉编译，运行时加载 Npcap wpcap.dll）
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# 4. macOS Apple Silicon 与 Intel 客户端（Demo 版，零 CGO；/dev/bpf + pf）
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-arm64 ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-amd64 ./cmd/kcp-over-tcp

# 运行全量测试与竞争检测
go test -tags pcap ./... -race
```
