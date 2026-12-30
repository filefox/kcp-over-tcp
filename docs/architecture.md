# Architecture, Protocol Design & Build Guide

**English** | [简体中文](architecture.zh-CN.md) | [← Back to README](../README.md)

---

## System Architecture

```text
[Local Apps / Clash Verge / OpenClash]                     [Remote Internet]
        │ (VLESS / HTTP / SOCKS5 / Forward + Clash)                ▲ (TCP / UDP)
        ▼                                                          │
  VLESS / HTTP / SOCKS5 / Forward Inbound                    Target Dialer
        │                                                          ▲
        ▼                                                          │
  StripedConn (0x01/0x02/0x03/0x04)          ◄── Pipes ────► stripeHub / prefixConn
        │                                                          ▲
        ▼                                                          │
  smux v2 Pool (High-BDP + DNS Hot-Switch + Reconnect) ◄───► smux v2 Server
        │                                                          ▲
        ▼                                                          │
  kcp-go v5 (brutal + StreamFEC + RS-HARQ fallback) ◄─────► kcp-go Listener
        │                                                          ▲
        ▼                                                          │
  Hybrid auto_tune + Adaptive FEC (RACK + OWD v2 + Hard-Policer Guard + Per-IP Bucket + ACK Bypass)
        │                                                          ▲
        ▼                                                          │
  AEAD (auto: AES-128/256-GCM / ChaCha20) + AES-HP + v2 Envelope (Pad/Keepalive/close_notify)
  + 8128 Replay + Hybrid PQ TLS 1.3 (X25519MLKEM768) Camouflage
        │                                                          ▲
        ▼                                                          │
  Dual-Stack Stateful Fake-TCP (IPv4/IPv6, 2-block SACK, 4-way FIN, ClientMux / Multi-Port Demux)
        │ (Eth + IPv4/IPv6 + TCP L2 Frames)                        ▲
        ▼                                                          │
  AF_PACKET / bpf(4) / WinDivert / Npcap ◄═ Net ═► AF_PACKET / bpf(4)
  (+ nftables / iptables / netsh / pf RST drop)      (+ NFQUEUE share_port + safe SOCK_DESTROY
                                                      + listen_ports auto-split + nftables/iptables)
```

---

## Codebase Layout

| Path | Responsibility |
| :--- | :--- |
| `pkg/dns` | Built-in RFC 1035 split DNS server (DoH/TCP/UDP upstreams, TTL LRU cache, dual-stack FakeIP pool & reverse lookup) |
| `pkg/routing` | TLS SNI / HTTP Host / QUIC v1 Initial SNI sniffers, domain trie & CIDR sets, `.srs`/text rule-sets, built-in CN/private/ad rules, channel-aware `Balancer`, and unified TCP/UDP `Dispatcher` |
| `pkg/inbound/mixed` | Single-port adaptive inbound multiplexing SOCKS5 (TCP+UDP), SOCKS4/4a, HTTP/CONNECT, and optional VLESS v0 |
| `pkg/inbound/tun` | Cross-platform TUN NIC (Linux `/dev/net/tun`, macOS `utun`, Windows Wintun) + gVisor user-space TCP/UDP stack (stubbed in `-tags lite`) |
| `pkg/inbound/tproxy` | Linux transparent TCP/UDP proxy (`IP_TRANSPARENT`, `SO_MARK` reply bypass, isolated `inet kot_tproxy` nftables table) |
| `pkg/inbound/sysproxy` | OS system proxy automation (Windows Registry / macOS `networksetup` / Linux GNOME `gsettings`) with snapshot restore |
| `pkg/transport` | Unified multi-transport abstractions (`Capabilities`, `PacketSession`, `ServerPacketConn`, `StreamSession`, `Dialer`) and Happy Eyeballs v3 racer |
| `pkg/transport/udpmasq` | Tier-2 zero-privilege UDP/HTTP3-Masquerade: real RFC 9000/9001 QUIC v1 Initial (`QUICChrome_146` / `Firefox 148` / `Safari 26.3`, `X25519MLKEM768` + `AES-128-ECB` HP), Handshake flight, 1-RTT Short Header HP (`0x40..0x7F`), masquerade proxy, busy-port skip & in-place `HopPort` |
| `pkg/transport/xhttp` | Tier-3 zero-privilege split `GET`/`POST` HTTP/2+TLS or plain HTTP stream fallback with time-windowed HMAC, inner X25519+PSK AEAD & reverse-proxy fallback |
| `pkg/uri` | `kot://` share URI encode/decode and terminal QR rendering (UTF-8 half-block / pure ASCII) |
| `cmd/kot` | CLI entrypoint, `init`/`run`/`share`, multi-transport privileged/unprivileged dispatch, local roaming watcher, `SIGHUP` hot-reload, and firewall management |
| `internal/config` | YAML parsing, `v3.0.0` zero-config optimal defaults (including `mixed`, `tun`, `tproxy`, `dns`, `routing`, `sysproxy`), O(1) `PortRange` coalescing & deterministic sampling, and transport validation |
| `internal/rawlink` | Platform capture/probe backends (default zero-CGO Linux `AF_PACKET`, L3 raw TCP, `wpcap.dll`, dynamic `WinDivert.dll`, `/dev/bpf`, privilege probing, and `NetWatcher`) |
| `internal/nfqueue` | Pure-Go zero-CGO Linux `NFQUEUE` (`fail-open bypass`) and `conntrack mark` port sharing |
| `internal/firewall` | `nftables` / `iptables` / `netsh` / `pf` RST-suppression, O(1) port-range rules, `share_port` dynamic timeout sets, and 3-tier Linux `< 5.3` fallback |
| `internal/netbind` | Cross-platform server-side `outbound_interface` egress binding for TCP/UDP, Full-Cone NAT, fallback, TLS probe, and DNS dials |
| `internal/packet` | Ethernet/IPv4/IPv6/TCP frame encoding/decoding, incremental RFC 1071 checksums, and AVX2 `TCPChecksum` |
| `internal/faketcp` | Dual-stack stateful Fake-TCP, `ClientMux` (`rxInFlight` FIFO), O(R) port-range demux, `share_port` hijack + cookie-verified `SOCK_DESTROY`, 2-block SACK, on-demand Timestamps & bidirectional `close_notify` + 4-way `FIN` |
| `internal/crypto` | AEAD session framing (`v2` typed envelope: stream / datagram / datagram FEC), hybrid PQ **X25519MLKEM768** TLS 1.3 handshake, `cipher: auto`, 8128-pkt replay window & `ServerHello` sampling |
| `internal/tunnel` | KCP/reliable-stream dual mode, `auto_tune` + burst-policer depth estimator, dynamic `StreamFEC`, native zero-HoL datagrams + Full-Cone NAT, 4-bucket size shaper, port hopping & `auto-stripe` |
| `internal/vless` | VLESS inbound server (TCP + native UDP) and TCP port forwarding (`forward`) |
| `internal/httpproxy` | HTTP/HTTPS (`CONNECT`) proxy inbound |
| `internal/socks5` | SOCKS5 proxy inbound (TCP + native UDP) |
| `internal/clash` | Clash `/clash.yaml`, `/merge.yaml`, `/proxies.yaml` provider and live `/status.json` telemetry |
| `internal/stats` | Runtime throughput, retransmission, FEC, and connection counters |

---

## Protocol & Engineering Deep-Dive

### 1. Dual-Stack Stateful Fake-TCP, L3/L4 Realism & Graceful Teardown (`v2.0.0`)
> **Breaking Change (`v2.0.0`)**: Legacy `v1.x` handshakes, legacy raw/TLS record framing (without v2 envelope), `KFIN`, legacy multi-stream `ctrlOp*` control messages, and 14-byte OOB v1 loss reports have been **completely removed**. `v2.0.0` endpoints only interoperate with `v2.0.0+` peers.

- **Realistic Handshake & Stack Profile**: Simulates standard IPv4/IPv6 TCP 3-way handshakes (`SYN` / `SYN-ACK` / `ACK`) matching browser/OS profiles (realistic initial receive windows, local NIC & kernel `MSS` clamping, `SACKPerm`, `Window Scale=7`, and on-demand **RFC 7323 Timestamps** matching Safari & Linux probes/fallback) and advances `seq`/`ack` via RFC 1982 arithmetic without introducing Fake-TCP-level retransmission or head-of-line blocking.
- **L3/L4 Stealth & Performance**:
  - **Virtual-Record-Aware `PSH` (Preserving Receiver GRO)**: Head and interior continuation segments of multi-segment virtual TLS records **never** set `PSH` (even after `>5ms` inter-batch gaps); only small packets, standalone idle-gap packets, and virtual-record tail segments set `PSH`, reducing bulk `PSH%` while allowing receiver Linux NIC GRO to coalesce >60% of frames.
  - **Smooth OS TCP Window**: Tracks cumulative RX bytes for monotonic auto-tuning growth and real `rxCh` queue backpressure without per-packet `unread` atomic decrements (eliminating both sawtooth window oscillation and cross-core cache-line ping-pong).
  - **RFC 2018 2-Block Deduplicated SACK & Anti-Ghost-ACK**: `tcpRxSeqTracker` tracks out-of-order segments to emit real RFC 2018 2-block deduplicated SACK options and never ACKs beyond the contiguous frontier; periodic 0B pure TCP ACKs mimic real TCP while a lock-free `txInFlight` guard skips redundant pure ACKs during in-flight data TX (eliminating `backward_ACK` and out-of-order IP IDs).
  - **Encrypted Variable Keepalive & Bidirectional `close_notify` + 4-Way `FIN`**: Idle connections send randomized `[12s, 22s)` variable-length (`46..110B` wire) encrypted `v2` Keepalive Ping/Pong records. Graceful closes send an exact **`24B` `close_notify`** record (`V2CloseNotifyLen = 24`, HMAC-SHA256 keyed by per-direction HP key and TCP `seq`) followed by a real 4-way TCP `FIN`/`FIN-ACK`/`ACK` teardown (replacing legacy `KFIN`), while unauthenticated plaintext `FIN`/`RST` remain silently dropped.

### 2. Kernel-Native Port Sharing (`share_port`), Safe `SOCK_DESTROY` & Multi-Port Server (`listen_ports`)
- **Port Sharing (default on Linux `:443`)**: Pure-Go zero-CGO `NFQUEUE` (`fail-open bypass`) plus `conntrack mark` (`internal/nfqueue`) allows `kot` to coexist with Caddy / Nginx / Xray on `:443`. Unauthenticated traffic stays on the kernel TCP stack; authenticated handshakes capture outbound kernel `SYN-ACK` (including `CHECKSUM_PARTIAL` offloaded packets, with bounded `10ms` `synAckSeen` wait) in `readLoop()` to learn `isnS` and L2/L3 tuples before hijacking transparently. The primary port remains in `NFQUEUE` during listener restarts, and slow-split active-probe fast-pass is tightened (`1180B / 150ms`).
  - **Cookie-Verified Two-Phase `SOCK_DESTROY` (`v2.0.0`)**: After hijacking a `share_port` flow, `internal/faketcp/sockdestroy_linux.go` reaps the orphaned kernel TCP socket via a two-phase netlink flow: (1) `SOCK_DIAG_BY_FAMILY` lookup verifying exact 4-tuple, address family, and destroyable non-`TCP_LISTEN` state (`ESTABLISHED|SYN_RECV|FIN_WAIT1|FIN_WAIT2|CLOSE_WAIT`); (2) `SOCK_DESTROY` bound to the exact 64-bit `idiag_cookie`. Because Linux's exact `SOCK_DESTROY` falls back to `listening_hash` when given `INET_DIAG_NOCOOKIE`, cookie binding guarantees co-hosted `:443` listeners (Caddy / Nginx / Xray) can **never** be aborted.
  - **Kernel-Plane `nftables` Hijack Sets**: In `nftables` mode, `RenderSharePortMultiRules` creates scoped dynamic timeout sets `hijack_v4` / `hijack_v6` (`size 65535; flags dynamic,timeout; timeout 5m;`), populated on `MarkShareHijack` alongside `ct mark`. A separated `SYN` `delete @hijack_*` rule runs before `SYN ct mark set 0 accept` (avoiding `NFT_BREAK` on missing-key deletes so client ephemeral-port reuse works seamlessly). Packets matching `@hijack_*` drop in-kernel with a `5m` TTL refresh before `ct mark` / `fin|rst` / `queue` checks (eliminating `conntrack`-expiry `NFQUEUE` storms and kernel `FIN`/`RST` leaks), and `filter_output` drops outbound kernel packets matching `@hijack_*`.
  - **Old-Kernel Automatic Fallback (Linux `< 5.3`)**: `Manager.Apply()` automatically falls back when dynamic timeout sets are unsupported: explicit `nftables` falls back from dynamic sets to legacy `ct mark`-only `nftables` (Linux 3.13+); `auto` cascades across `nftables` dynamic sets → legacy `ct mark` `nftables` → `iptables`/`ip6tables`.
- **Single-Process Multi-Port Auto-Split (`listen_ports`)**: On Linux startup, `detectKernelTCPListeners` inspects `/proc/net/tcp` and `/proc/net/tcp6`, assigns ports with existing listeners to `SharePorts` (`NFQUEUE`), and routes free ports to standalone raw-table RST suppression while generating unified multi-port cBPF filters, firewall rules, and session mappings.
- **Multi-NIC Egress Binding (`outbound_interface`)**: `internal/netbind` binds server-side outbound TCP/UDP, active-probe fallback, TLS fingerprint probing, and public DNS queries to a configured interface (supports Ethernet and L3 `wg0`/`tun0`, skips loopback/private DNS addresses, uses `SO_BINDTODEVICE` + source-IP bind on Linux for both competing default metrics and `ip rule` policy routing, `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, and `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows).

### 3. Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`), `v2` Envelope & Cipher Negotiation
- **Real Hybrid PQ Key Exchange (`v2.0.0`)**: Uses Go's `crypto/mlkem` (ML-KEM-768) combined with ephemeral X25519 (`X25519MLKEM768`, group `0x11ec`): the client sends a genuine `1216B` (`1184B` ML-KEM-768 encap key + `32B` X25519) key share, and the server responds with a genuine `1120B` (`1088B` ML-KEM-768 ciphertext + `32B` X25519) key share; both shared secrets feed HKDF-SHA256 (`kcp-tcp-v2-tls-keys`) to derive forward-secret per-direction AEAD keys, IVs, and HP keys.
- **AEAD & Anti-Replay**: `cipher: auto` negotiates the mutually supported AEAD cipher during handshake (`aes-128-gcm`, `aes-256-gcm`, or `chacha20-poly1305`), paired with `AES(hpKey, AEADTag)` header protection and an RFC 6479 **8128-packet** O(1) anti-replay ring window.
- **Optional TLS 1.3 Camouflage (`tls.enabled`)**: Examples and deploy scripts set `tls.enabled: true` by default; setting `false` on the client switches to native encrypted Fake-TCP frames (saving 4 bytes of record overhead). `v2.0.0+` servers auto-detect TLS 1.3 vs native frames per handshake (including `share_port` `NFQUEUE`), so matching `tls.enabled` on the server is only needed to control standalone active-probe fallback behavior. When enabled:
  - **Modern PQ `ClientHello` Fingerprints** (aligned with `utls` / Xray-core, distinct RFC 8701 GREASE selection, spanning 2 MSS-bounded TCP segments with bounded server-side out-of-order reassembly; PSK HMAC-SHA256 auth tag sits in the 32-byte `SessionID`):
    - **Chrome 155** (`chrome` / `HelloChrome_155` / `hellochrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`): 15 cipher suites (+ GREASE), `ML-DSA-44/65/87`, `ALPS (0x44cd)`, `trust_anchors (0xca34)`, `GREASE ECH (0xfe0d)`, no `padding (0x0015)`.
    - **Firefox 148** (`firefox` / `HelloFirefox_148` / `hellofirefox_148`, JA4 `t13d1715h2_5b57614c22b0_a54fffd0eb61`): 17 cipher suites, `X25519MLKEM768` + `X25519` + `P-256` key share, `delegated_credentials (0x0022)`, `record_size_limit (0x001c)`, `zlib/brotli/zstd` cert compression, `GREASE ECH (0xfe0d)`.
    - **Safari 26.3** (`safari` / `HelloSafari_26_3` / `hellosafari_26_3`, JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`): 20 cipher suites (+ GREASE), `X25519MLKEM768` + independent `X25519`, `zlib` cert compression, RFC 7323 Timestamps.
  - **4-Record `ServerHello` Flight, Profile Sampling & Probe-Oracle Closure**: Samples real-site `ServerHello` flight profiles (probing via local interface IP when available) and returns a 4-record RFC 8446 `ServerHello + CCS + EncryptedExtensions/Cert/CertVerify + Finished` flight bounded by local NIC/kernel MSS with debounced cached retries (including `share_port`). Unauthenticated probes and replayed `ClientHello`s exhibit identical failure/fallback behavior (`tls.fallback_addr` on standalone ports; straight kernel pass-through in `share_port` mode), closing active-probe oracles.
  - **`v2` Record Envelope, Mixed Virtual Multi-Segment TLS & Small-Batch Coalescing**:
    - Every TLS Application Data payload carries a 1-byte `v2` envelope supporting small-packet random padding (`1..48B`), medium-packet (`[256, 1340]`) tail jitter (`1..16B`, eliminating fixed `smux` remainder peaks such as `1206B`/`1214B`), and variable-length (`46..110B`) keepalive Ping/Pong.
    - Mixed bulk KCP + `StreamFEC` bursts emit virtual multi-segment `17 03 03` TLS records (~5–16 KB spanning multiple MTU segments with independent per-packet AEAD decryption and zero HoL under loss), while small-packet batches coalesce multiple complete TLS 1.3 records into a single TCP segment (preserving `ackDupCount` and single-accounting per TCP segment on server RX).
  - **Quiet-Tuple Rotation**: Client slots gracefully rotate to a fresh ephemeral 5-tuple when idle `≥30s` past `15–20min` age.

### 4. Hybrid `auto_tune`, Dynamic FEC / Type-II RS-HARQ & `auto-stripe`
- **Hybrid `auto_tune` (default in `brutal` mode)**: Shares token-bucket pacing and KCP admission buckets per remote IP with zero-delay pure-ACK bypass inside a `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` state machine:
  - **BBRv2/v3**: 3-sample `winMaxFilter` (`10s` TX / `10min` RX), micro-queue `PROBE_RTT` avoidance (skips periodic `30s` `0.5×` slashes while near-`minRTT` samples persist), fast `600–1200ms` route-shift `0.7×` rebase, short-burst velocity memory (`burstLearnedBps`, `5min` half-life), RTT-clocked `bbrStartup`, and app-limited `probeUp` guards.
  - **PCC Vivace + `pacePhaseStats`**: Combines receiver OOB pre-FEC loss reports and a 64-packet 3-sigma step detector (`lossTracker`) with `down/cruise/up` phase buckets to separate random link loss from policer congestion; launches delivery-anchored `ProbeDown` (`0.35–0.80×`) during flat-RTT overload.
  - **WebRTC GCC Trendline & Low-Residual-Loss RTT Immunity**: `rttTrendEstimator` (8-sample OLS slope) with `4s` fast `PROBE_RTT` and `3s` `drain-rtt-rebase` separates base-RTT shifts from standing queues; strict lossless (`retrans < 1%`, `lossEWMA < 1.5%`, non-RTO, fresh OOB `< 2%`) governs `auto_fec` scale-down, while `losslessRate` relaxes to post-FEC KCP loss `< 3%`, non-RTO, and fresh OOB `< 15%` to prevent `queue-bloat` / `rtt-bloat` / `standing-queue` rate cuts, and KCP's BDP window clamps to `2×minSRTT` only when `lossEWMA >= 4%` (otherwise `refSRTT` up to `500ms`).
  - **Idle Anti-Snap, Diurnal Careful Resume & Static Fallback**: Short idles (`<30s`) retain learned caps while longer idles (`≥30s`) restart `bbrStartup` at `0.85×`; client `fec-memory.json` keeps 6 (4-hour) cross-day EWMA slots validated with Safe Retreat. Setting `auto_tune: false` reverts to classic Brutal with overload backoff.
  - **Asymmetric Hard-Policer Protection, High-RTT Stability & `dead_link` Healing (`v2.0.0`)**:
    - Guards asymmetric uplinks (e.g., 50M home upload vs 1000M download) against hard-policer FEC death spirals: raises `overrunThresh` only when low-rate `phaseDown` confirms random loss, anchors `bbrStartup` `policer-overrun` to true delivery (not first-RTT burst peaks), immediately caps FEC on overrun, permits locking asymmetric `<25%` `knownWireCapBps` ceilings, escapes `probeCruise` overdrive dead-zones, caps FEC in `probeDown`, and preserves confirmed ceilings across `idleResetStartup`.
    - Suppresses `policer-knee` on proven high-random-loss `extFEC` routes (`randomLossEst >= 12%`), protects cold-start `ext-FEC` escalation with `fecStartupSettling`, applies exponential anti-oscillation backoff to `ext-down`, scales high-RTT `varPad` and BDP buffers (`smux` `32 MiB` / `24 MiB`, `senderQueueCap 512`, `makeKCPBucket 768 KiB`), isolates dead sibling `LostSegs`, and heals KCP `dead_link` upon valid ACK recovery.
- **Single-Stream Encrypted Control Handshake (`ctrlOpInitV2 = 0x06`, `v2.0.0`) & Warm Streams (`0x04`)**: Consolidates bandwidth, asymmetric directional ceilings (`max_down_bandwidth_mbps` / `max_up_bandwidth_mbps`, clamped by `max_bandwidth_mbps` and client top-level caps via `min(global, endpoint)`, then negotiated per direction as `min(server_tx, client_rx)` / `min(server_rx, client_tx)`), capability flags (`capStripeReinject`, `capWarmStream`, `capDynamicFEC`, `capExtFEC`, `capTailFEC`, `capHARQ`, `capStreamFEC`), Careful Resume priors, and initial FEC memory into a single randomly padded (`32..160B`) `CtrlMagic (0x03)` stream inside `smux` (with randomized `9s–15s` `smux` keepalives).
- **Sliding-Window `StreamFEC` (`capStreamFEC = 0x40`) & Type-II RS-HARQ**:
  - **Extended Cauchy + Rolling XOR Encoding**: Uses disjoint rolling XOR accumulators (`O(1)`, zero GF multiplies) whenever intervals do not overlap, falling back to Extended Cauchy (`GF(2⁸)`) with **cache-line-tiled 1-call SIMD kernels** (`gfCauchy{1,2,4}{GFNI,AVX2,SSSE3}` with 32B/64B padding) where `1-to-4` reads each source vector once to emit 4 repair shards simultaneously; adds a single `+22ms` delayed cross-burst Cauchy tail packet when effective tail loss `≥8%`.
  - **Gilbert-Elliott Burst Sizing & Lossy First-Chunk Duplication**: `lossTracker.ConditionalBurstLoss()` tracks post-loss 3-packet burst risk and `4×16` sub-window peaks blended into `tailLossPermilleLocked`; on lossy multi-pipe paths, `<16 KiB` initial stream chunks (`seq=0`) duplicate onto an idle sibling pipe.
  - **Zero-Pool Flat 64-Slot Decoder & Fast-Path Pre-Scan**: `streamDecRingSlots = 64` inline buffers eliminate `sync.Pool` churn (`0 allocs/op` on RX hot path); metadata pre-scan skips matrix/GF work when `missingCnt == 0` (`23–61 ns/op`). Retains all 64 encoder slots for decoupled `harqStart`/`harqLen` coverage (`2.3×–3×` wider HARQ window at zero extra RAM).
  - **Multi-ISA GF(2⁸) Kernels (Pure Go, Zero CGO)**: Runtime dispatch across `AVX2+GFNI` (`VGF2P8AFFINEQB`), `AVX2`, `SSSE3`, `ARM64 NEON+EOR3` (`VEOR3`), `NEON`, and pure `Scalar` with CPU-aware window profiles (`Scalar=24 / LowCPU=36 / Fast=44 / RS=40`).
  - **Statistical Sizing & Anti-Oscillation**: Combines 3-sigma step-change detection & two-proportion phase tests (`lossTracker` + `pacePhaseStats`), `MinFECParityForConfidence(conf=0.95)`, burst-aware effective `K`, a **`4%` pure-XOR guard** enforced uniformly across all 4 clean scale-down paths (`ext-clean`, `clean-fast`, `cold-converge`, and `stable`, with `ext-clean` holding `4%` unless `trueZeroLoss` `< 0.2%`), and exponential clean-drop backoff (`600<<backoff` clean packets before `4% → 0%`).
  - **256-Bit RACK Adaptive Reorder Window, 18-Byte OWD v2 Reports & Passive MSS/Blackhole Clamp**: `rxSeenWindow` (`rxMaxReorderDist = 240`) holds reordering gaps up to `clamp(0.75×minSRTT, 15ms, 80ms)` with decay after 32 clean flushes and couples wait time into `SetStreamFECHARQWaitMs`. The 18-byte `lossReportOOB` reports monotonic cumulative loss (with sender-side unsigned underflow guards against reorder deductions) and carries forward KCP `ts` OWD queue depth + GCC slope to exempt reverse-only RTT bloat from blocking `ext-loss` scaling. Fake-TCP passively captures peer SYN/SYN-ACK `MSS` (`SafeKCPMTU`) and applies RFC 8899 blackhole clamp (`1200`) after 2 consecutive zero-ACK retransmit windows.
  - **Type-II RS-HARQ Support**: Preserves 10-byte OOB NACK `typeHARQParity` / `typeHARQTailParity` repair before KCP ARQ, alongside block RS tiers (`0% → 10/3 → 20/8 → 20/12 → 40/x`, up to `95%`) when `StreamFEC` is disabled.
- **Bidirectional Utilization & High-RTT-Aware `auto-stripe` with Express Interactive Lane (`v2.0.0`)**: Transparently bonds `N` independent Fake-TCP + KCP tunnels and steers chunks away from backlogged pipes (`txMaxSN - rxUNA`). Interactive flows hold `1` pipe; high-RTT high-BDP routes (`SRTT ≥ 100ms`, `cap ≥ 300 Mbps`) hold `≥3` pipes even at `0%` loss; under-utilized bulk flows (`≥16 Mbps`, `<55%` of directional ceiling) step along `{1,2,3,4,6,8}` with a `+15%` marginal-gain guard (reverting with a `60s` ceiling if gain is missing) and `90s` `shrinkHold`. `perPipeBDP` and `senderQueueCap` divide by **active** sessions (`2s` progress window) so idle standby slots never starve active windows. Under concurrent bulk download or upload load:
  - **Non-blocking background slot expansion**: `slotDialerLoop` / `kickDialSlots` dial standby `auto-stripe` slots asynchronously so pool expansion never stalls foreground requests.
  - **Symmetric TX+RX `PeerBusyScore` & Proactive Express Interactive Lane (`v2.0.0`)**: Lock-free symmetric TX+RX rate tracking (`PeerTxBps`, `PeerRxBps`, `lastBulkTxNs`, `lastBulkRxNs`) ensures `IsPeerStripeBulk` / `IsPeerBulk` / `PeerBusyScore` detect both saturated downloads and saturated multi-pipe uploads; `ClientPool` proactively pre-warms the dedicated `expressSlot` whenever bulk traffic begins so interactive streams and latency probes bypass busy bulk KCP queues with near-idle RTT.
  - **Per-session pacing isolation, RFC 8382 SBD & LAS scheduling**: Bulk sessions cap `interval` at `clamp(avgSRTT/6, 15ms, 25ms)` while light/new sibling sessions keep `interval=10ms` and `ACKNoDelay(true)`. Sibling-pipe `OWD` queue covariance (`r ≥ 0.65`) suppresses redundant bandwidth expansion and holds aggregate host rate constant during initial splits (`NoteStripeProbe`). `StripedConn` applies `100ms`-half-life LAS (`16 KiB` chunking & tighter reinject under `64 KiB`), distinguishes `FIN` / `RST` (`0xFFFFFFFF`, preserving buffered error bodies) / `ErrUnexpectedEOF` truncation, and dynamically bounds reorder buffers (`1–32 MiB`) via reader throughput and `GOMEMLIMIT`.
  - **ECF/BLEST Path-Aware Scheduling, Outlier-Resistant SRTT, Multi-Port Hunting & Abrupt-Close Abort**: `PacedPacketConn` exposes lock-free per-pipe telemetry (`PeerPipeMetrics`: `InFlight`, `SRTTMs`, `DelivBps`, `LossRate`, `Stalled`), enabling `StripedConn` to schedule interactive chunks via MinRTT and bulk chunks via **ECF (Earliest Completion First)** with a **BLEST Head-of-Line guard** that waits for a fast pipe rather than stalling behind a slow congested ECMP leg. Multi-session `avgSRTT` filters out chronic slow outlier stripes (`> 1.75×min + 40ms`) so one degraded leg never triggers false host-wide `queue-bloat`. `ClientPool` monitors per-slot RTT/loss, gracefully drains and rotates chronic outlier slots (`> 1.75×best + 50ms` or `+8%` loss for `≥12s`), and supports optional `server_ports` (e.g. `["40443"]` or `["40443-40450"]`) with EWMA port-quality tracking and failure cooldown backoff. On abrupt peer `Close()` without an ordered `CloseWrite()` `FIN`, `StripedConn` immediately signals `ErrStreamReset` and aborts server-side TX writes so cancelled downloads stop pumping zombie origin bytes across the WAN.
  - **Fast Dead-Pipe Detection, Exclusion, Reaping & `stripeHub` Orphan RST**: Combines authenticated RX timestamps (`ClientConn.LastRxNano`, `ServerConn.PeerLastAuthRxNano`) with KCP `SessionTelemetry` (`DeadLink`, `MaxXmit`). The client pool excludes stalled slots after `3s` without authenticated RX (`DeadLink` or `InFlight > 0 && MaxXmit >= 5`) and reaps/redials dead slots on a `2s` ticker after `12s` (`DeadLink` or `MaxXmit >= 10`) or `50s` silent loss; the server reaps dead sessions on a `3s` ticker after `12s` (`DeadLink` or `MaxXmit >= 12`) or `35s` silent loss and calls `ClosePeer`. `stripeHub` lowers orphan TTL to `5s` and emits an 8-byte `stripeChunkRST` (`0xFFFFFFFF`) to arrived pipes before closing so `StripedConn.Read` unblocks promptly with `ErrStreamReset`.

### 5. Domain Endpoints, DNS Hot-Switch & Multi-Endpoint Clash Gateway
- Client `server_addr` accepts bare domain or IP (default `:443`), `domain:port`, `IPv4:port`, and `[IPv6]:port`.
- Domain endpoints refresh every `dns_refresh_interval` (default `60s`) with round-robin anti-flap and failure resilience; IP changes hot-switch shared `RawLink` BPF rules, OS firewall rules, tunnel pools, and Clash Provider `IP-CIDR`/`IP-CIDR6` anti-loop rules without restarting.
- A single process can aggregate multiple `endpoints[]` across VLESS, HTTP, SOCKS5, and TCP forward inbounds and serve `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml`.

### 6. Zero-Allocation Pipeline & Platform Backends
- **Hot-Path Buffers, 256-bit `VAES+VPCLMULQDQ` AES-GCM, Strict-FIFO `rxInFlight` & Linux `sendmmsg`/GRO**: Pooled `[1600]byte` buffers with 54-byte headroom pair with 256-bit `VAES+VPCLMULQDQ` AES-GCM and 8-block batched `VAES` HP masks (init self-test fallback), AVX2 `TCPChecksum` (`sumBytesAVX2`), and a zero-alloc 32768-bit `segmentHeap` bitmap. Both `ServerConn` and `ClientMux` enforce strict FIFO ordering on inline small-packet RX fast-paths via `rxInFlight` and cache coarse RX timestamps (`coarseNowNs`, refreshed every 32 packets) to avoid per-packet `time.Now()` overhead. Linux TX uses `SYS_SENDMMSG` batching (64 frames/syscall) by default to preserve per-packet Brutal/BBR pacing and virtual-interface compatibility, with opt-in `PACKET_VNET_HDR` TCP GSO via `KCP_ENABLE_GSO=1`; RX rings accept full `64 KiB` GRO frames de-coalesced per flow by `SplitCoalescedFrames`.
- **Pure-Go Zero-CGO Linux Backend (`CGO_ENABLED=0`)**: Native `AF_PACKET` + kernel cBPF for older glibc (`<2.32`), Alpine, and `linux/arm64`.
- **Windows Npcap Backend**: Zero-CGO build; dynamically loads `wpcap.dll` via `syscall.NewLazyDLL` at runtime and skips virtual TUN/Wintun adapters.
- **macOS `bpf(4)` + `pf` Backend (Demo — Untested on Real Mac)**: Zero-CGO cross-compile using `/dev/bpfN` and a scoped `com.apple/kot` `pf` anchor (client mode only, requires `sudo`).

### 7. Multi-Transport Zero-Privilege Stack, Autonomous Inbounds, Native Datagrams, Size Shaper & Port Hopping (`v3.0.0`)
- **Three-Tier Transports & Happy Eyeballs v3**: `pkg/transport` unifies `PacketSession` / `ServerPacketConn` / `StreamSession`. `transport: auto` runs non-intrusive `ProbeRawPrivilege()` first: privileged environments use Tier-1 Fake-TCP (Linux L2 `AF_PACKET`, L3 `ppp0`/`tun0`/`wg0`, Windows dynamic `WinDivert.dll` / Npcap, macOS `/dev/bpf`); unprivileged hosts skip `rawlink`/firewall cleanly and race Tier-2 `udp-h3masq` against Tier-3 `xhttp` (`180ms` stagger, 5-minute sticky cache, instant failure demotion).
- **Real RFC 9000/9001 QUIC v1 `udpmasq` & `xhttp`**: `udpmasq` (`kot-udp-v3-*`) emits standards-compliant RFC 9001 QUIC v1 Initial packets (auto-decrypted by Wireshark/`tshark 4.4.19`) carrying `QUICChrome_146` / `Firefox 148` / `Safari 26.3` TLS 1.3 `ClientHello`s with `X25519MLKEM768 (0x11ec)`, `ALPN=h3`, Chrome 146 QTPs (`0x3127`, `0x3128="10AF"`, `0x0011`, `0x0020=65536`, GREASE), Server Initial `ACK` + `ServerHello`, synthetic Handshake flights, and AES-128-ECB HP-protected 1-RTT Short Headers (uniform byte-0 spread across `0x40..0x7F` with unmasked DCID for zero-drop `HopPort`). Unauthenticated probes forward to `udp.masquerade_addr`, and busy ports (e.g., Caddy HTTP/3 on UDP `:443`) are skipped automatically when free ports exist in `listen_ports`. `xhttp` (`kot-xhttp-v1-*`, `X-Request-Token`) splits `GET`/`POST` over HTTP/2+TLS (`h2` ALPN) and bypasses KCP/FEC to run `smux` directly; when `xhttp.cf_dynamic` is enabled, it automatically switches to `packet-up` mode (`GET ?m=p` + pipelined `Content-Length` `POST ?seq=<n>`) with keyed 8-hex masked subdomains, compact base64url HMAC edge authentication, preferred-edge TCP+TLS racing with exact-IP pinning, and multi-domain `429` quota failover (see [Cloudflare Dynamic XHTTP](cloudflare-xhttp.md)).
- **Native Zero-HoL UDP Datagrams & RTT-Aware Size Shaper**: `FrameKindDatagram` / `FrameKindDatagramFEC` bypass KCP ARQ and `smux` while sharing Brutal/BBR pacing, featuring 6B fragmentation/reassembly (2s TTL, 256 slots), non-blocking `<= 8ms` forward XOR FEC, and session-level RFC 4787 Full-Cone NAT; the 4-bucket (`[64..384]`..`[1101..1460]`) size ladder interleaves probes with RTT-scaled timeouts and congestion guards (`linkRawLoss < 0.25`, `max(45ms, baseRTT/2)`) to adapt `kcp.mtu` without false clamps on congested WAN links.
- **O(1) Port Ranges & Smooth Hopping**: Coalesced ranges compile into O(1) cBPF `JGE`/`JGT` and firewall range rules (`udpmasq` deterministically binds up to 64 sockets), supporting time/byte-triggered in-place `HopPort` (UDP) and make-before-break draining (Fake-TCP).

---

## Referenced Open-Source Protocols & Research

| Protocol / Project / RFC | Mechanism Adopted / Adapted | Primary Module |
| :--- | :--- | :--- |
| **[KCP](https://github.com/xtaci/kcp-go)** & **[smux](https://github.com/xtaci/smux)** | Reliable low-latency ARQ (`fast2`/`fast3`/`brutal`) and stream multiplexing | `third_party/kcp-go`, `internal/tunnel` |
| **Tetrys (RFC 9407)** | On-the-fly sliding-window erasure coding & incremental matrix decoding | `third_party/kcp-go/stream_fec.go` |
| **[Tsubasa](https://github.com/AFK-in-RL/tsubasa)** | Conceptual ideas only (no code shared): rolling XOR / Cauchy window coding, low-CPU adaptive sizing & multi-port/per-path quality selection | `third_party/kcp-go/stream_fec.go`, `internal/tunnel/{brutal,client}.go` |
| **MPTCP (RFC 8684), ECF (CoNEXT '17) & BLEST (IFIP '16)** | Per-pipe completion-time chunk scheduling, interactive MinRTT preference & Head-of-Line blocking avoidance across heterogeneous-RTT stripes | `internal/tunnel/stripe.go`, `internal/tunnel/brutal.go` |
| **Happy Eyeballs v2 (RFC 8305)** | Multi-port `server_ports` EWMA quality hunting, failure cooldown backoff & make-before-break chronic outlier slot rotation | `internal/tunnel/client.go`, `internal/config/config.go` |
| **WebRTC FlexFEC/ULPFEC & Tambur (NSDI '23)** | Burst-aware window sizing & binomial-confidence parity solving | `third_party/kcp-go/fec.go`, `internal/tunnel/brutal.go` |
| **[`klauspost/reedsolomon`](https://github.com/klauspost/reedsolomon)** | GF(2⁸) SIMD split-table structure & legacy block RS tiers (`10/3`..`40/x`) | `third_party/kcp-go/gf256*.{go,s}`, `fec.go` |
| **TCP RACK-TLP (RFC 8985)** | Time-based adaptive reorder holdback (`rxSeenWindow` 256-bit, `15–80ms`) | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **QUIC Recovery (RFC 9002) & DPLPMTUD (RFC 8899)** | Loss-window pacing guards & zero-ACK MTU blackhole clamp (`1200`) | `internal/tunnel/brutal.go`, `internal/faketcp/` |
| **BBRv2/v3 & IETF Careful Resume** | `Startup/Drain/ProbeBW/ProbeRTT`, `winMaxFilter`, diurnal prior validation | `internal/tunnel/brutal.go`, `loss_est.go` |
| **PCC Vivace (NSDI '18)** | Utility-oriented phase probing (`pacePhaseStats`: two-proportion phase comparison) | `internal/tunnel/loss_est.go` |
| **WebRTC GCC & LEDBAT++ (RFC 6817)** | Trendline OLS slope & monotonic OWD min-filter cross-guard (`lossReportOOB`) | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **[Hysteria Brutal](https://v2.hysteria.network/)** | Loss-compensated wire-rate token-bucket pacing with ACK bypass | `internal/tunnel/brutal.go` |
| **uTLS / Xray-core & VLESS** | PQ TLS 1.3 `X25519MLKEM768` fingerprints (Chrome/Firefox/Safari) & VLESS inbound | `internal/crypto/tls_camouflage.go`, `internal/vless/` |
| **RFC 2018 / RFC 7323 / RFC 8446** | 2-block deduplicated SACK, on-demand TCP Timestamps, 4-record TLS 1.3 ServerHello & `close_notify` | `internal/faketcp/stack.go`, `internal/crypto/` |
| **RFC 6479 / RFC 1982 / RFC 1071** | O(1) 8128-pkt anti-replay bitmap, serial wraparound & incremental checksums | `internal/crypto/`, `internal/faketcp/`, `internal/packet/` |

---

## Build From Source

> Patched `kcp-go` is vendored under `third_party/kcp-go` (wired via `replace` in `go.mod`). Linux, Windows, and macOS builds are all **pure-Go zero-CGO static binaries** (`Makefile` default), plus `-tags lite` for routers (excluding the embedded gVisor TUN stack in favor of zero-copy Linux TProxy). Legacy CGO `fastcgo`/`libpcap` (`-tags pcap`) has been completely removed.

```bash
git clone https://github.com/filefox/kot.git && cd kot

# 1. Default build / zero-CGO static cross-compilation (recommended)
make build          # current platform full static build (linux/amd64 ~15.6 MiB)
make build-all      # linux/{amd64,arm64,armv7,mipsle} + windows/amd64 + darwin/arm64

# 2. Router / embedded lite build (drops gVisor TUN, keeps TProxy + Mixed + DNS + Routing)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags lite -trimpath -ldflags="-s -w" -o kot-lite ./cmd/kot     # ~13.3 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags lite -trimpath -ldflags="-s -w" -o kot-arm64-lite ./cmd/kot # ~11.4 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -tags lite -trimpath -ldflags="-s -w" -o kot-armv7-lite ./cmd/kot # ~11.8 MiB
CGO_ENABLED=0 GOOS=linux GOARCH=mipsle GOMIPS=softfloat go build -tags lite -trimpath -ldflags="-s -w" -o kot-mipsle-lite ./cmd/kot # ~13.5 MiB

# 2. Manual zero-CGO static builds
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kot ./cmd/kot
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kot-linux-arm64 ./cmd/kot
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kot.exe ./cmd/kot
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kot-darwin-arm64 ./cmd/kot

# Run full test suite with race detector
go test -race ./...
```
