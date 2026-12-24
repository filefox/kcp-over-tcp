# Architecture, Protocol Design & Build Guide

**English** | [简体中文](architecture.zh-CN.md) | [← Back to README](../README.md)

---

## System Architecture

```text
[Local Apps / Clash Verge / OpenClash]                     [Remote Internet]
        │ (VLESS TCP/UDP | SOCKS5 | Forward)                       ▲ (TCP / UDP)
        ▼                                                          │
  VLESS / SOCKS5 / Forward Inbound                           Target Dialer
        │                                                          ▲
        ▼                                                          │
  StripedConn (InFlight-Aware Multi-Pipe) ◄── 0x02/0x01 ───► stripeHub / prefixConn
        │                                                          ▲
        ▼                                                          │
  smux v2 Pool (16M/32M High-BDP + Reconnect) ◄─ Streams ──► smux v2 Server
        │                                                          ▲
        ▼                                                          │
  kcp-go v5 (mode: brutal + FEC + Shared Per-IP Bucket) ◄──► kcp-go Listener
        │                                                          ▲
        ▼                                                          │
  Brutal Wire Pacer + Adaptive FEC Parity Pruning (Per-IP Shared Bucket + Zero-Delay ACK Bypass)
        │                                                          ▲
        ▼                                                          │
  AEAD (AES-256-GCM / ChaCha20) + AES-HP + 8128-Packet Anti-Replay + TLS 1.3 Camouflage
        │                                                          ▲
        ▼                                                          │
  Stateful Fake-TCP (Zero-Copy 54B Headroom Frame Pool + ClientMux / 4-Tuple Demux)
        │ (Eth + IPv4 + TCP L2 Frames)                             ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET / bpf(4) ◄═ Internet (Fake-TCP) ═► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh / pf RST suppression)                     (+ nftables / iptables)
```

---

## Protocol & Engineering Deep-Dive

### 1. Stateful Fake-TCP & L3/L4 Header Camouflage
- Simulates genuine TCP 3-way handshakes (`SYN` / `SYN-ACK` / `ACK` carrying `MSS=1460`, `SACKPerm`, `Window Scale=7`) and advances `seq`/`ack` via RFC 1982 wrap-around arithmetic without introducing Fake-TCP-level retransmission or head-of-line blocking.
- **L3/L4 Hardening**:
  - Dynamic `PSH` flags: full-MTU bulk bursts emit pure `ACK`; small/boundary frames (`<1200B` or `>2ms` gap) set `PSH|ACK`.
  - Naturally varying TCP receive window (`62000–65535`), randomized initial IP ID (including `SYN-ACK`), jittered NAT keepalives (`0.75×–1.50×`), and graceful `FIN|ACK` on close.

### 2. Xray REALITY-Style TLS 1.3 Camouflage
- **Chrome 155 `ClientHello` Fingerprint** (aligned with `refraction-networking/utls` `HelloChrome_155` / Xray-core `hellochrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`): Includes 15 cipher suites (+ GREASE), `X25519MLKEM768` (`0x11ec`) hybrid key share (real `crypto/mlkem` 768 encapsulation key + independent X25519 key), `ML-DSA-44/65/87` (`0x0904–0x0906`), `SCT (0x0012)`, Brotli `compress_certificate (0x001b)`, new `ALPS (0x44cd)` (omitted when ALPN is single `http/1.1` per Xray #7539), Chrome Root Store `trust_anchors (0xca34)`, BoringSSL `GREASE ECH (0xfe0d)`, randomized Chrome 106+ extension order, and no `padding (0x0015)` (~1923–2019B across 2 TCP segments, verified parseable by Go stdlib `crypto/tls`, with bounded server-side out-of-order reassembly). Ephemeral **X25519** keys are embedded in `key_share`, nonces in `Random`, and PSK HMAC-SHA256 authentication in the 32-byte `SessionID`.
- **1-RTT Authenticated Handshake & Realistic Flight Volume**: The server responds with a realistic ~2.9–4.1 KB 3-segment TLS 1.3 `ServerHello + CCS + Encrypted Cert` flight while keeping Segment 1 self-contained so authentication still completes in **1 RTT with zero added latency**. The client sends realistic `ChangeCipherSpec + Finished` before KCP data.
- **Active-Probe REALITY Fallback (`tls.fallback_addr`)**: Unauthenticated probes (`openssl s_client`, `curl`, wrong PSK, disallowed SNI) are transparently relayed from Fake-TCP to a real HTTPS origin (auto-defaulting to `tls.server_names[0]:443`, e.g. `www.microsoft.com:443`; set `"none"` to disable), returning genuine X.509 certificate chains and HTTP/2 responses with graceful `FIN|ACK`. Includes strict TCP out-of-order reassembly and `8192B` GRO-aware capture snaplen to handle modern >1500B post-quantum ML-KEM768 multi-segment `ClientHello` probes cleanly. Authenticated traffic never touches this path (0% overhead).
- **Virtual Multi-Segment TLS 1.3 Records + Header Protection**: On bulk bursts (`>=1000B`), Packet 1 declares a realistic 4–7 segment (5–10 KB) `17 03 03` TLS Application Data record length and subsequent packets omit the redundant 5-byte header (saving 5 B/pkt while preserving independent per-packet AEAD decryption with zero HoL under loss). Combined with `AES-256(hpKey, AEADTag)` counter masking and an RFC 6479 **8128-packet** O(1) anti-replay ring window.

### 3. Hybrid BBRv3 / PCC Vivace / Brutal Auto-Tuning, Adaptive FEC & Multi-Pipe Striping
- **Hybrid `auto_tune` Bandwidth & Congestion Controller (enabled by default)**: Shares token-bucket pacing and KCP admission buckets per remote IP with zero-delay pure-ACK bypass inside a `bbrStartup → bbrDrain → bbrProbeBW (Cruise / ProbeDown / ProbeUp / ProbeRTT)` state machine:
  - **BBRv2/v3 primitives**: 3-sample windowed max-filter (`winMaxFilter`, modeled on Linux `win_minmax`: `10s` TX / `10min` RX), active `PROBE_RTT` (`0.5×` drain), and app-limited `probeUp` guards;
  - **PCC Vivace + `phaseFate` loss classification**: Combines receiver-side OOB pre-FEC loss reports and a 64-packet 3-sigma step-change tracker (`lossTracker`) with `down/cruise/up` phase buckets to separate genuine random link loss from policer/congestion drops; launches delivery-anchored `ProbeDown` (`0.35–0.80×`) during flat-RTT cruise overload with delivery-invariance and excess-loss utility guards;
  - **WebRTC GCC Trendline & lossless-RTT protection**: `rttTrendEstimator` (8-sample OLS slope) paired with 4s fast `PROBE_RTT` and a 3s `drain-rtt-rebase` fallback separates evening BGP base-RTT shifts (rebases `minSRTT` and clears stale caps) from lossy standing bufferbloat (trims `×0.94` only when accompanied by loss); strict lossless (`retrans < 1%`, `lossEWMA < 1.5%`, non-RTO, fresh OOB loss `< 2%`) governs `auto_fec` scale-down, while rate-throttling immunity (`losslessRate`) relaxes to post-FEC KCP loss `< 3%`, non-RTO, and fresh OOB loss `< 15%` to skip `queue-bloat`/`rtt-bloat`/`standing-queue` rate cuts and keep `probeUp` advancing, and KCP's BDP `sndwnd` clamps to `2×minSRTT` only when `lossEWMA >= 4%` (otherwise `refSRTT` up to `500ms`);
  - **Idle Anti-Snap & Diurnal Careful Resume**: Short idles (`<30s`) preserve learned evening caps while extended idles (`>=30s`) clear stale caps and restart `bbrStartup` at `0.85×`; client-side `fec-memory.json` stores 6-slot (4-hour) cross-day EWMA priors validated with Careful Resume Safe Retreat;
  - **Static fallback & overload protection**: With `auto_tune: false`, falls back to classic Brutal (`1.08 × target × fecFactor / (1 - loss)`) with `×0.85` overload backoff above `55%` sustained loss and `×1.10` recovery below `32%`.
- **Encrypted Control Negotiation (`CtrlMagic 0x03`)**: Exchanges `bandwidth_mbps`, `max_bandwidth_mbps` (`min(server, client)`), dynamic/extended FEC capability flags, Careful Resume priors, and initial FEC memory inside the encrypted smux tunnel (100% backwards-compatible).
- **Adaptive FEC Parity Pruning & Extended K=40 Tiers (`kcp.auto_fec`, enabled by default)**:
  - Uses deterministic 1%-granularity fractional dithering on the lock-free TX hot path before AEAD framing, unlocking dynamic tiers `0% → 10/3 (10–30%) → 20/8 (40%) → 20/12 (50–60%) → 40/x (up to 95%)` plus `tail`/`HARQ` repair when negotiated via `capDynamicFEC`/`capExtFEC`;
  - **Clean scale-down, `ext-loss` policer rollback & hysteresis**: Smoothly prunes parity down to `0%` on sustained clean flows (saving up to 30% traffic & line rate); both `loss` and K=40 `ext-loss` escalations arm `fecProbeActive` (under BBR fixed wire budgets, `>=22%` relative loss reduction with `>=75%` goodput retained passes, and proven high random-loss links are protected), rolling back FEC, resetting peak/cruise filters, and pinning `knownWireCapBps` on confirmed policer stalls (with monotonic `probeUp` rejection clamping); `ext-down` adds a `4s` post-escalation hold, `2.5s` step spacing, `10%` deadband, and tiered step cap (`10%` at `<=40%`, `15%` above `40%`) to stop 1-second `ext-down`↔`ext-loss` flapping;
  - **Idle / Sparse Protection (`≥ 12s`)**: Sparse traffic never scales down, and `≥ 12s` without continuous flow restores full configured parity to protect fresh connections.
  - **100% backwards-compatible** with existing `v1.x` receivers; set `kcp.auto_fec: false` to lock static FEC.
- **Bandwidth-Utilization & High-RTT-Aware Multi-Pipe Striping (`stripe_conns: 2–8` or `auto`)**: Transparently bonds `N` independent Fake-TCP + KCP tunnels into a single ordered TCP stream, steering chunks away from stalled pipes using real-time KCP in-flight backlog (`txMaxSN - rxUNA`). In `auto` mode, high-RTT high-BDP routes (`SRTT >= 100ms`, `cap >= 300 Mbps`) hold at least `3` pipes during bulk transfer even at `0%` loss, and under-utilized bulk flows (`>= 16 Mbps`, `< 55%` of `max_bandwidth_mbps`) step gradually along `{1,2,3,4,6,8}` with a `+15%` marginal-gain check (reverting with a `60s` ceiling if throughput does not rise). `perPipeBDP` and `senderQueueCap` divide by **active** sessions (`2s` progress window) rather than idle standby slots so standby pipes never starve active `sndwnd`.

### 4. Zero-Allocation Packet Pipeline & Backends
- **Hot-Path Buffers**: Pooled `[1600]byte` buffers with precomputed 54-byte L2/L3/L4 header templates perform in-place AEAD sealing and incremental RFC 1071 checksums (`0 B/op, 0 allocs/op`).
- **`fastcgo` Assembly Trampolines (`linux/amd64`, zero `//go:linkname`)**: Cuts libpcap C call overhead from `24.06 ns/op` down to **`3.16 ns/op` (7.6× faster)** with non-blocking `pcap_next_ex` and `unix.Poll` idle sleep.
- **Pure-Go Zero-CGO Linux Backend (`CGO_ENABLED=0`)**: Native `AF_PACKET` + kernel cBPF with zero `.so`/glibc dependencies (ideal for older glibc `<2.32` / Alpine / low-RAM VPSes, ~20–27% lower RSS).
- **Zero-CGO Windows Npcap Backend**: Built with `CGO_ENABLED=0` (no MinGW/Npcap SDK needed); dynamically loads `C:\Windows\System32\Npcap\wpcap.dll` via Win32 `syscall.NewLazyDLL` at runtime, maps physical NIC IPv4 to `\Device\NPF_{GUID}`, and skips Clash TUN/Wintun virtual adapters.
- **Pure-Go macOS `bpf(4)` + `pf` Backend (Demo — Untested on Real Mac)**: Built with `CGO_ENABLED=0` for `darwin/arm64` and `darwin/amd64` (no Xcode/osxcross needed); opens `/dev/bpfN` directly with an in-kernel classic BPF filter and `BIOCSHDRCMPLT`, resolves physical `en*` routes past `utun` interfaces, and suppresses kernel `RST`s under a scoped `com.apple/kcp-over-tcp` `pf` anchor. Client mode only; requires root (`sudo`).

---

## Build From Source

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux fastcgo assembly + libpcap (recommended; requires libpcap-dev & gcc)
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux pure-Go static binary (zero CGO, native AF_PACKET + kernel cBPF)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 3. Windows amd64 single-file binary (zero CGO build; dynamically loads Npcap wpcap.dll at runtime)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# 4. macOS Apple Silicon & Intel client binaries (Demo, zero CGO; /dev/bpf + pf)
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-arm64 ./cmd/kcp-over-tcp
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp-darwin-amd64 ./cmd/kcp-over-tcp

# Run full unit, crypto, Fake-TCP, KCP/Brutal/AutoFEC, SOCKS5, VLESS & E2E race test suite
go test -tags pcap ./... -race
```
