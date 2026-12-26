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
  Hybrid auto_tune + Adaptive FEC (RACK + OWD v2 + Per-IP Bucket + Zero-Delay ACK Bypass)
        │                                                          ▲
        ▼                                                          │
  AEAD (auto: AES-128/256-GCM / ChaCha20) + AES-HP + 8128 Replay + Optional TLS 1.3 Camouflage
        │                                                          ▲
        ▼                                                          │
  Dual-Stack Stateful Fake-TCP (IPv4/IPv6, KFIN, ClientMux / Multi-Port Demux)
        │ (Eth + IPv4/IPv6 + TCP L2 Frames)                        ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET / bpf(4) ◄═ Net ═► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh / pf RST drop)      (+ NFQUEUE share_port / listen_ports auto-split
                                                      + nftables / iptables)
```

---

## Codebase Layout

| Path | Responsibility |
| :--- | :--- |
| `cmd/kcp-over-tcp` | CLI entrypoint, multi-port auto-split (`listen_ports`), DNS hot-switch loop, firewall setup, and version info |
| `internal/config` | YAML parsing, defaults, domain/IPv4/IPv6 `server_addr` parsing, `listen_ports`, and validation |
| `internal/rawlink` | Platform L2 backends (`fastcgo` libpcap, `AF_PACKET`, `wpcap.dll`, `/dev/bpf`), cBPF programs, `SYS_SENDMMSG`, and route/MAC discovery |
| `internal/nfqueue` | Pure-Go zero-CGO Linux `NFQUEUE` (`fail-open bypass`) and `conntrack mark` port sharing |
| `internal/firewall` | `nftables` / `iptables` / `netsh` / `pf` RST-suppression, `share_port` kernel-plane `hijack_v4`/`hijack_v6` dynamic timeout sets, and 3-tier Linux `< 5.3` fallback chain (`nftables` dynamic sets → legacy `ct mark` `nftables` → `iptables`) |
| `internal/netbind` | Cross-platform server-side `outbound_interface` egress binding for TCP/UDP, fallback, TLS probe, and DNS dials (`SO_BINDTODEVICE` + source-IP bind on Linux, `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows) |
| `internal/packet` | Ethernet/IPv4/IPv6/TCP frame encoding/decoding, incremental RFC 1071 checksums, and AVX2 `TCPChecksum` (`sumBytesAVX2`) |
| `internal/faketcp` | Dual-stack stateful Fake-TCP, `ClientMux`, multi-port server demux, shared-port `SYN-ACK` hijack, fallback relay, and `KFIN` |
| `internal/crypto` | AEAD session framing, `cipher: auto` negotiation, 256-bit `VAES+VPCLMULQDQ` AES-GCM & 8-block batched `VAES` HP, 8128-packet replay window, and TLS 1.3 camouflage/probe parsing |
| `internal/tunnel` | KCP session setup, hybrid `auto_tune`, dynamic FEC / Type-II RS-HARQ, `auto-stripe`, `CtrlMagic (0x03)`, and diurnal `fec-memory.json` |
| `internal/vless` | VLESS inbound server and TCP port forwarding (`forward`) |
| `internal/httpproxy` | HTTP/HTTPS (`CONNECT`) proxy inbound |
| `internal/socks5` | SOCKS5 proxy inbound (TCP/UDP) |
| `internal/clash` | Clash `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml` provider and anti-loop rules |
| `internal/fastcgo` | `linux/amd64` assembly trampolines (zero `//go:linkname`) |
| `internal/stats` | Runtime throughput, retransmission, FEC, and connection counters |

---

## Protocol & Engineering Deep-Dive

### 1. Dual-Stack Stateful Fake-TCP & Authenticated Close (`KFIN`)
- Simulates standard IPv4/IPv6 TCP 3-way handshakes (`SYN` / `SYN-ACK` / `ACK` with `MSS=1460`, `SACKPerm`, `Window Scale=7`) and advances `seq`/`ack` via RFC 1982 arithmetic without introducing Fake-TCP-level retransmission or head-of-line blocking.
- **L3/L4 Hardening & `KFIN`**: Dynamic `PSH` (pure `ACK` on full-MTU bursts, `PSH|ACK` on small packets or `>2ms` gaps), varying TCP receive windows (`62000–65535`), randomized initial IP ID (including `SYN-ACK`), and jittered NAT keepalives (`0.75×–1.50×`). Graceful closes send an AEAD-authenticated `KFIN` frame to reclaim server state immediately while unauthenticated plaintext `FIN`/`RST` packets remain silently dropped.

### 2. Kernel-Native Port Sharing (`share_port`) & Multi-Port Server (`listen_ports`)
- **Port Sharing (default on Linux `:443`)**: Pure-Go zero-CGO `NFQUEUE` (`fail-open bypass`) plus `conntrack mark` (`internal/nfqueue`) allows `kcp-over-tcp` to coexist with Caddy / Nginx / Xray on `:443`. Unauthenticated traffic stays on the kernel TCP stack; authenticated handshakes capture outbound kernel `SYN-ACK` (including `CHECKSUM_PARTIAL` offloaded packets) in `readLoop()` to learn `isnS` and L2/L3 tuples before hijacking transparently.
  - **Kernel-Plane `nftables` Hijack Sets (`v1.7.2`)**: In `nftables` mode, `RenderSharePortMultiRules` creates scoped dynamic timeout sets `hijack_v4` / `hijack_v6` (`size 65535; flags dynamic,timeout; timeout 5m;`), populated on `MarkShareHijack` alongside `ct mark`. A separated `SYN` `delete @hijack_*` rule runs before `SYN ct mark set 0 accept` (avoiding `NFT_BREAK` on missing-key deletes so client ephemeral-port reuse and legacy-client reconnects work seamlessly without manual firewall cleanup). Packets matching `@hijack_*` drop in-kernel with a `5m` TTL refresh before `ct mark` / `fin|rst` / `queue` checks (eliminating `conntrack`-expiry `NFQUEUE` storms and kernel `FIN`/`RST` leaks), and `filter_output` drops outbound kernel packets matching `@hijack_*`.
  - **Old-Kernel Automatic Fallback (Linux `< 5.3`)**: `Manager.Apply()` automatically falls back when dynamic timeout sets are unsupported: explicit `nftables` falls back from dynamic sets to legacy `ct mark`-only `nftables` (Linux 3.13+); `auto` cascades across `nftables` dynamic sets → legacy `ct mark` `nftables` → `iptables`/`ip6tables`.
- **Single-Process Multi-Port Auto-Split (`listen_ports`)**: On Linux startup, `detectKernelTCPListeners` inspects `/proc/net/tcp` and `/proc/net/tcp6`, assigns ports with existing listeners to `SharePorts` (`NFQUEUE`), and routes free ports to standalone raw-table RST suppression while generating unified multi-port cBPF filters, firewall rules, and session mappings.
- **Multi-NIC Egress Binding (`outbound_interface`)**: `internal/netbind` binds server-side outbound TCP/UDP, active-probe fallback, TLS fingerprint probing, and public DNS queries to a configured interface (supports Ethernet and L3 `wg0`/`tun0`, skips loopback/private DNS addresses, uses `SO_BINDTODEVICE` + source-IP bind on Linux for both competing default metrics and `ip rule` policy routing, `IP_BOUND_IF`/`IPV6_BOUND_IF` on macOS, and `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows).

### 3. Cipher Negotiation & Optional TLS 1.3 Camouflage (`tls.enabled`)
- **AEAD & Anti-Replay**: `cipher: auto` negotiates the mutually supported AEAD cipher during handshake (`aes-128-gcm`, `aes-256-gcm`, or `chacha20-poly1305`), paired with `AES-256(hpKey, AEADTag)` header protection and an RFC 6479 **8128-packet** O(1) anti-replay ring window.
- **Optional TLS 1.3 Camouflage**: Examples and deploy scripts set `tls.enabled: true` by default; setting `false` on the client switches to native encrypted Fake-TCP frames (saving 4 bytes of record overhead). `v1.7.2+` servers auto-detect TLS 1.3 vs native frames per handshake, so matching `tls.enabled` on the server is only needed for pre-`v1.7.2` compatibility or controlling standalone probe fallback. When enabled:
  - **Modern PQ `ClientHello` Fingerprints** (aligned with `utls` / Xray-core, all offering `X25519MLKEM768 (0x11ec)` before `X25519`, spanning 2 TCP segments with bounded server-side out-of-order reassembly; ephemeral X25519 sits in `key_share` and the PSK HMAC-SHA256 tag in the 32-byte `SessionID`):
    - **Chrome 155** (`chrome` / `HelloChrome_155` / `hellochrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`): 15 cipher suites (+ GREASE), `ML-DSA-44/65/87`, `ALPS (0x44cd)`, `trust_anchors (0xca34)`, `GREASE ECH (0xfe0d)`, no `padding (0x0015)`.
    - **Firefox 148** (`firefox` / `HelloFirefox_148` / `hellofirefox_148`, JA4 `t13d1715h2_5b57614c22b0_a54fffd0eb61`): 17 cipher suites, `X25519MLKEM768` reusing `X25519` + `P-256` key share, `delegated_credentials (0x0022)`, `record_size_limit (0x001c)`, `zlib/brotli/zstd` cert compression, `GREASE ECH (0xfe0d)`.
    - **Safari 26.3** (`safari` / `HelloSafari_26_3` / `hellosafari_26_3`, JA4 `t13d2013h2_a09f3c656075_7f0f34a4126d`): 20 cipher suites (+ GREASE), `X25519MLKEM768` + independent `X25519`, `zlib` cert compression.
  - **1-RTT Auth & Active-Probe Fallback**: Server returns a ~2.9–4.1 KB 3-segment `ServerHello + CCS + Encrypted Cert` flight (Segment 1 is self-contained for 1-RTT auth). On standalone ports, unauthenticated probes relay transparently to `tls.fallback_addr` (default `tls.server_names[0]:443`; `"none"` disables); in `share_port` mode they pass straight through to the co-located kernel TCP service.
  - **Virtual Multi-Segment `17 03 03` TLS Records**: Bulk bursts (`≥1000B`) emit one ~11–14.6 KB record header every 8–10 packets; subsequent packets omit the 5-byte header while keeping independent per-packet AEAD decryption (zero HoL under loss and longer equal-size GSO runs).
  - **Dual-Mode Server Auto-Detect & Quiet-Tuple Rotation**: Servers auto-detect TLS 1.3 camouflage vs native frames per handshake (including `share_port` `NFQUEUE` pass-through) without requiring strict dual-end TLS flag parity; client slots gracefully rotate to a fresh ephemeral 5-tuple when idle `≥30s` past `15–20min` age.

### 4. Hybrid `auto_tune`, Dynamic FEC / Type-II RS-HARQ & `auto-stripe`
- **Hybrid `auto_tune` (default in `brutal` mode)**: Shares token-bucket pacing and KCP admission buckets per remote IP with zero-delay pure-ACK bypass inside a `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` state machine:
  - **BBRv2/v3**: 3-sample `winMaxFilter` (`10s` TX / `10min` RX), micro-queue `PROBE_RTT` avoidance (skips periodic `30s` `0.5×` slashes while near-`minRTT` samples persist), fast `600–1200ms` route-shift `0.7×` rebase, short-burst velocity memory (`burstLearnedBps`, `5min` half-life), RTT-clocked `bbrStartup`, and app-limited `probeUp` guards.
  - **PCC Vivace + `phaseFate`**: Combines receiver OOB pre-FEC loss reports and a 64-packet 3-sigma step detector (`lossTracker`) with `down/cruise/up` phase buckets to separate random link loss from policer congestion; launches delivery-anchored `ProbeDown` (`0.35–0.80×`) during flat-RTT overload.
  - **WebRTC GCC Trendline & Low-Residual-Loss RTT Immunity**: `rttTrendEstimator` (8-sample OLS slope) with `4s` fast `PROBE_RTT` and `3s` `drain-rtt-rebase` separates base-RTT shifts from standing queues; strict lossless (`retrans < 1%`, `lossEWMA < 1.5%`, non-RTO, fresh OOB `< 2%`) governs `auto_fec` scale-down, while `losslessRate` relaxes to post-FEC KCP loss `< 3%`, non-RTO, and fresh OOB `< 15%` to prevent `queue-bloat` / `rtt-bloat` / `standing-queue` rate cuts, and KCP's BDP window clamps to `2×minSRTT` only when `lossEWMA >= 4%` (otherwise `refSRTT` up to `500ms`).
  - **Idle Anti-Snap, Diurnal Careful Resume & Static Fallback**: Short idles (`<30s`) retain learned caps while longer idles (`≥30s`) restart `bbrStartup` at `0.85×`; client `fec-memory.json` keeps 6 (4-hour) cross-day EWMA slots validated with Safe Retreat. Setting `auto_tune: false` reverts to classic Brutal with overload backoff.
  - **Consecutive Speedtest & Extreme-Loss Stability (`v1.7.2`)**: Suppresses `policer-knee` on proven high-random-loss `extFEC` routes (`randomLossEst >= 12%` with `peerRawLoss < randomLossEst + 15%`), lets `fecCovered && !rtoDominated` hold cruise, prevents transient `>=35%` physical loss storms from pinning `knownWireCapBps` when recent `burstLearnedBps` exceeds the transient bottleneck (`>1.35×`, `5m` window), adds `idleResetStartup` / `lastFECDownAt` / `6`-window `500ms` `mtu-blackhole` guards, and isolates dead/stalled session `LostSegs` from host-wide `deltaLost` whenever healthy sibling pipes exist.
  - **High-RTT & Cold-Start Optimizations (`v1.7.3`)**: Adds the `fecStartupSettling` guard so cold-start `ext-FEC` escalation does not prematurely exit `bbrStartup`; adds exponential anti-oscillation backoff to `ext-down` (expanding cooldown and clean-window streaks while capping step size at `10%` after bounce); scales high-RTT `varPad` tolerance with `minSRTT`, enables `reverseOnlyRTT` during `idleResetStartup`, and raises the `fromStartup` jitter floor from `0.25×` to `0.50×`; expands high-BDP buffers (`smux` `MaxReceiveBuffer 24→32 MiB` / `MaxStreamBuffer 12→24 MiB`, `senderQueueCap 256→512`, `makeKCPBucket 384→768 KiB`) and sizes `coldSnd` from `max(refRate, min(ceilingRef, 128 Mbps))`; adds high-RTT mid-bandwidth `auto-stripe` tiers (`srtt ≥ 120ms`, `loss ≥ 15%/18%`) and extends `shrinkHold` to `90s`.
- **Encrypted Control Channel (`CtrlMagic 0x03`) & Warm Streams (`WarmStreamMagic 0x04`)**: Negotiates `bandwidth_mbps`, asymmetric directional ceilings via `ctrlOpMaxBandwidth` (`max_down_bandwidth_mbps` and `max_up_bandwidth_mbps`, each clamped by `max_bandwidth_mbps` and top-level client local environment caps via `min(global, endpoint)`, then negotiated per direction as `min(server_tx, client_rx)` / `min(server_rx, client_tx)`), capability flags (`capStripeReinject`, `capWarmStream`, `capDynamicFEC`, `capExtFEC`, `capTailFEC`, `capHARQ`, `capStreamFEC`), Careful Resume priors, and initial FEC memory inside smux.
- **Sliding-Window `StreamFEC` (`capStreamFEC = 0x40`, `v1.7.0`) & RS-HARQ Fallback**:
  - **Extended Cauchy + Rolling XOR Encoding**: Uses disjoint rolling XOR accumulators (`O(1)`, zero GF multiplies) whenever intervals do not overlap, falling back to Extended Cauchy (`GF(2⁸)`) with **cache-line-tiled 1-call SIMD kernels** (`gfCauchy{1,2,4}{GFNI,AVX2,SSSE3}` with 32B/64B padding) where `1-to-4` reads each source vector once to emit 4 repair shards simultaneously; adds a single `+22ms` delayed cross-burst Cauchy tail packet when effective tail loss `≥8%`.
  - **Gilbert-Elliott Burst Sizing & Lossy First-Chunk Duplication**: `lossTracker.ConditionalBurstLoss()` tracks post-loss 3-packet burst risk and `4×16` sub-window peaks blended into `tailLossPermilleLocked`; on lossy multi-pipe paths, `<16 KiB` initial stream chunks (`seq=0`) duplicate onto an idle sibling pipe.
  - **Zero-Pool Flat 64-Slot Decoder & Fast-Path Pre-Scan**: `streamDecRingSlots = 64` inline buffers eliminate `sync.Pool` churn (`0 allocs/op` on RX hot path); metadata pre-scan skips matrix/GF work when `missingCnt == 0` (`23–61 ns/op`). Retains all 64 encoder slots for decoupled `harqStart`/`harqLen` coverage (`2.3×–3×` wider HARQ window at zero extra RAM).
  - **Multi-ISA GF(2⁸) Kernels (Pure Go, Zero CGO)**: Runtime dispatch across `AVX2+GFNI` (`VGF2P8AFFINEQB`), `AVX2`, `SSSE3`, `ARM64 NEON+EOR3` (`VEOR3`), `NEON`, and pure `Scalar` with CPU-aware window profiles (`Scalar=24 / LowCPU=36 / Fast=44 / RS=40`).
  - **Statistical Sizing & Anti-Oscillation**: Combines exact one-sided binomial/Fisher tests (`lossTracker` + `phaseFate`), Wilson upper confidence (`z=0.35`) + `MinFECParityForResidual(targetResidual=0.020)`, burst-aware effective `K`, a **`4%` pure-XOR guard** enforced uniformly across all 4 clean scale-down paths (`ext-clean`, `clean-fast`, `cold-converge`, and `stable`, with `ext-clean` holding `4%` unless `trueZeroLoss` `< 0.2%`), and exponential clean-drop backoff (`600<<backoff` clean packets before `4% → 0%`).
  - **256-Bit RACK Adaptive Reorder Window, OWD v2 Cross-Guard & Passive MSS/Blackhole Clamp**: `rxSeenWindow` (`rxMaxReorderDist = 240`) holds reordering gaps up to `clamp(0.75×minSRTT, 15ms, 80ms)` with decay after 32 clean flushes and couples wait time into `SetStreamFECHARQWaitMs`. Backward-compatible 18-byte `lossReportOOBV2` reports monotonic cumulative loss (plus sender-side unsigned underflow guards against reorder deductions) and carries forward KCP `ts` OWD queue depth + GCC slope to exempt reverse-only RTT bloat from blocking `ext-loss` scaling. Fake-TCP passively captures peer SYN/SYN-ACK `MSS` (`SafeKCPMTU`) and applies RFC 8899 blackhole clamp (`1200`) after 2 consecutive zero-ACK retransmit windows.
  - **Legacy Fallback & Type-II RS-HARQ**: Automatically falls back to block RS tiers (`0% → 10/3 → 20/8 → 20/12 → 40/x`, up to `95%`) + OOB v1 (`14B`) when speaking with older peers, preserving 10-byte OOB NACK `typeHARQParity` / `typeHARQTailParity` repair before KCP ARQ.
- **Utilization & High-RTT-Aware `auto-stripe` with Concurrent Low-Latency Isolation (`v1.7.1 / v1.7.2`)**: Transparently bonds `N` independent Fake-TCP + KCP tunnels and steers chunks away from backlogged pipes (`txMaxSN - rxUNA`). Interactive flows hold `1` pipe; high-RTT high-BDP routes (`SRTT ≥ 100ms`, `cap ≥ 300 Mbps`) hold `≥3` pipes even at `0%` loss; under-utilized bulk flows (`≥16 Mbps`, `<55%` of `max_bandwidth_mbps`) step along `{1,2,3,4,6,8}` with a `+15%` marginal-gain guard (reverting with a `60s` ceiling if gain is missing). `perPipeBDP` and `senderQueueCap` divide by **active** sessions (`2s` progress window) so idle standby slots never starve active windows. Under concurrent bulk load:
  - **Non-blocking background slot expansion**: `slotDialerLoop` / `kickDialSlots` dial standby `auto-stripe` slots asynchronously so pool expansion never stalls foreground requests.
  - **Bidirectional `PeerBusyScore` & Express Interactive Lane**: `server.go` scores pipe load via bidirectional `PeerBusyScore` (`txInFlight` + lock-free `PeerRxBps`); `OpenStream` / `buildWarmEntry` exclude saturated bulk slots and steer new or interactive streams onto an idle sibling slot when `auto-stripe` is enabled.
  - **Per-session pacing isolation, RFC 8382 SBD & LAS scheduling**: Bulk sessions cap `interval` at `clamp(avgSRTT/6, 15ms, 25ms)` while light/new sibling sessions keep `interval=10ms` and `ACKNoDelay(true)`. Sibling-pipe `OWD` queue covariance (`r ≥ 0.65`) suppresses redundant bandwidth expansion and holds aggregate host rate constant during initial splits (`NoteStripeProbe`). `StripedConn` applies `100ms`-half-life LAS (`16 KiB` chunking & tighter reinject under `64 KiB`), distinguishes `FIN` / `RST` (`0xFFFFFFFF`, preserving buffered error bodies) / `ErrUnexpectedEOF` truncation, and dynamically bounds reorder buffers (`1–32 MiB`) via reader throughput and `GOMEMLIMIT`.
  - **Fast Dead-Pipe Detection, Exclusion, Reaping & `stripeHub` Orphan RST (`v1.7.2`)**: Combines authenticated RX timestamps (`ClientConn.LastRxNano`, `ServerConn.PeerLastAuthRxNano`) with KCP `SessionTelemetry` (`DeadLink`, `MaxXmit`). The client pool excludes stalled slots after `3s` without authenticated RX (`DeadLink` or `InFlight > 0 && MaxXmit >= 5`) and reaps/redials dead slots on a `2s` ticker after `8s` (`DeadLink` or `MaxXmit >= 10`) or `25s` silent loss; the server reaps dead sessions on a `3s` ticker after `12s` (`DeadLink` or `MaxXmit >= 12`) or `35s` silent loss and calls `ClosePeer`. `stripeHub` lowers orphan TTL to `5s` and emits an 8-byte `stripeChunkRST` (`0xFFFFFFFF`) to arrived pipes before closing so `StripedConn.Read` unblocks promptly with `ErrStreamReset`.

### 5. Domain Endpoints, DNS Hot-Switch & Multi-Endpoint Clash Gateway
- Client `server_addr` accepts bare domain or IP (default `:443`), `domain:port`, `IPv4:port`, and `[IPv6]:port`.
- Domain endpoints refresh every `dns_refresh_interval` (default `60s`) with round-robin anti-flap and failure resilience; IP changes hot-switch shared `RawLink` BPF rules, OS firewall rules, tunnel pools, and Clash Provider `IP-CIDR`/`IP-CIDR6` anti-loop rules without restarting.
- A single process can aggregate multiple `endpoints[]` across VLESS, HTTP, SOCKS5, and TCP forward inbounds and serve `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml`.

### 6. Zero-Allocation Pipeline & Platform Backends
- **Hot-Path Buffers, 256-bit `VAES+VPCLMULQDQ` AES-GCM & Linux `sendmmsg`/GRO**: Pooled `[1600]byte` buffers with 54-byte headroom pair with 256-bit `VAES+VPCLMULQDQ` AES-GCM and 8-block batched `VAES` HP masks (init self-test fallback), AVX2 `TCPChecksum` (`sumBytesAVX2`), and a zero-alloc 32768-bit `segmentHeap` bitmap. Linux TX uses `SYS_SENDMMSG` batching (64 frames/syscall) by default to preserve per-packet Brutal/BBR pacing and virtual-interface/legacy-peer compatibility, with opt-in `PACKET_VNET_HDR` TCP GSO via `KCP_ENABLE_GSO=1`; RX rings accept full `64 KiB` GRO frames de-coalesced per flow by `SplitCoalescedFrames` (backwards-compatible with older peers).
- **`fastcgo` Assembly Trampolines (`linux/amd64`, zero `//go:linkname`)**: Reduces libpcap CGO overhead from `24.06 ns/op` to `3.16 ns/op` with `unix.Poll` idle sleep.
- **Pure-Go Zero-CGO Linux Backend (`CGO_ENABLED=0`)**: Native `AF_PACKET` + kernel cBPF for older glibc (`<2.32`), Alpine, and `linux/arm64`.
- **Windows Npcap Backend**: Zero-CGO build; dynamically loads `wpcap.dll` via `syscall.NewLazyDLL` at runtime and skips virtual TUN/Wintun adapters.
- **macOS `bpf(4)` + `pf` Backend (Demo — Untested on Real Mac)**: Zero-CGO cross-compile using `/dev/bpfN` and a scoped `com.apple/kcp-over-tcp` `pf` anchor (client mode only, requires `sudo`).

---

## Referenced Open-Source Protocols & Research

| Protocol / Project / RFC | Mechanism Adopted / Adapted | Primary Module |
| :--- | :--- | :--- |
| **[KCP](https://github.com/xtaci/kcp-go)** & **[smux](https://github.com/xtaci/smux)** | Reliable low-latency ARQ (`fast2`/`fast3`/`brutal`) and stream multiplexing | `third_party/kcp-go`, `internal/tunnel` |
| **Tetrys (RFC 9407)** | On-the-fly sliding-window erasure coding & incremental matrix decoding | `third_party/kcp-go/stream_fec.go` |
| **[Tsubasa](https://github.com/AFK-in-RL/tsubasa)** | Rolling XOR / Cauchy window coding concepts & low-CPU adaptive sizing | `third_party/kcp-go/stream_fec.go`, `internal/tunnel/brutal.go` |
| **WebRTC FlexFEC/ULPFEC & Tambur (NSDI '23)** | Burst-aware window sizing & residual-loss-constrained parity solving | `third_party/kcp-go/fec.go`, `internal/tunnel/brutal.go` |
| **[`klauspost/reedsolomon`](https://github.com/klauspost/reedsolomon)** | GF(2⁸) SIMD split-table structure & legacy block RS tiers (`10/3`..`40/x`) | `third_party/kcp-go/gf256*.{go,s}`, `fec.go` |
| **TCP RACK-TLP (RFC 8985)** | Time-based adaptive reorder holdback (`rxSeenWindow` 256-bit, `15–80ms`) | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **QUIC Recovery (RFC 9002) & DPLPMTUD (RFC 8899)** | Loss-window pacing guards & zero-ACK MTU blackhole clamp (`1200`) | `internal/tunnel/brutal.go`, `internal/faketcp/` |
| **BBRv2/v3 & IETF Careful Resume** | `Startup/Drain/ProbeBW/ProbeRTT`, `winMaxFilter`, diurnal prior validation | `internal/tunnel/brutal.go`, `loss_est.go` |
| **PCC Vivace (NSDI '18)** | Utility-oriented phase probing (`phaseFate`: exact binomial & Fisher tests) | `internal/tunnel/loss_est.go` |
| **WebRTC GCC & LEDBAT++ (RFC 6817)** | Trendline OLS slope & monotonic OWD min-filter cross-guard (`lossReportOOBV2`) | `internal/tunnel/loss_est.go`, `internal/tunnel/brutal.go` |
| **[Hysteria Brutal](https://v2.hysteria.network/)** | Loss-compensated wire-rate token-bucket pacing with ACK bypass | `internal/tunnel/brutal.go` |
| **uTLS / Xray-core & VLESS** | PQ TLS 1.3 `X25519MLKEM768` fingerprints (Chrome/Firefox/Safari) & VLESS inbound | `internal/crypto/tls_camouflage.go`, `internal/vless/` |
| **RFC 6479 / RFC 1982 / RFC 1071** | O(1) 8128-pkt anti-replay bitmap, serial wraparound & incremental checksums | `internal/crypto/`, `internal/faketcp/`, `internal/packet/` |

---

## Build From Source

> Patched `kcp-go` is vendored under `third_party/kcp-go` (wired via `replace` in `go.mod`). Pass `-X main.version=v1.7.3 -X main.commit=<sha> -X main.buildDate=<rfc3339>` to embed release metadata.

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux amd64 fastcgo + libpcap (recommended; requires libpcap-dev & gcc)
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux amd64 / arm64 pure-Go static binary (zero CGO, native AF_PACKET + kernel cBPF)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-static ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-linux-arm64 ./cmd/kcp-over-tcp

# 3. Windows amd64 single-file binary (zero CGO build; loads Npcap wpcap.dll at runtime)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# 4. macOS Apple Silicon & Intel client binaries (Demo, zero CGO; /dev/bpf + pf)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-arm64 ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-amd64 ./cmd/kcp-over-tcp

# Run full test suite with race detector
go test -tags pcap ./... -race
```
