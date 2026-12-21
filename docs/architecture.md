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

### 3. Brutal Pacing, Adaptive FEC & Multi-Pipe Striping
- **Loss-Compensated Brutal Wire Pacer + Overload Self-Protection**: Inspects KCP/FEC headers in real time so pure ACK packets bypass pacing completely (zero added ACK latency), aggregates loss & token-bucket pacing per remote IP (`1.08 × target × fecFactor / (1 - loss)`), and gently backs off (`×0.85`) if sustained `>55%` loss with stalled ACKed delivery indicates a hard-port policer collapse (then recovers `×1.10` once loss drops below `32%`).
- **Encrypted Bandwidth Auto-Negotiation (`CtrlMagic 0x03`)**: On connect, client and server automatically exchange target bandwidths inside the encrypted smux channel and apply `min(server_mbps, client_mbps)` per IP (100% backwards-compatible).
- **Adaptive FEC Parity Pruning (`kcp.auto_fec`, enabled by default)**:
  - Starts at the **full configured FEC** (default `10/3` = `30%`, never exceeding configured `parity_shards`) and evaluates live post-FEC KCP loss on the lock-free TX hot path using deterministic 1%-granularity fractional dithering before AEAD encryption and Fake-TCP framing:
    - **Warm-up + Smooth Scale-Down (min `0%` / `10/0`)**: Holds full `30%` for the first **10s** of continuous lossless flow (`≥16 PUSH/s` within `250ms–1s` windows and `< 1%` loss), then smoothly steps down **`-1%` every 2s** (`30% → 20%` at `30s`, `10%` at `50s`, `0%` at `70s`), saving up to **30%** metered traffic, wire rate & CPU while smoothly syncing Brutal's `fecFactor` (`1.30 → 1.00`).
    - **Fast Scale-Up (max configured `parity_shards`)**: Any post-FEC loss (`≥ 1%`) scales up rapidly (`+5%`/tier within ~500ms, or **250ms instant jump to full `30%`** on heavy spikes `≥ 14%`).
    - **Idle / Sparse Protection (`≥ 12s`)**: Sparse/intermittent traffic never triggers scale-down, and after `≥ 12s` without continuous flow (ignoring background smux keepalives), FEC automatically restores to the **full configured `30%` (`10/3`)** so the first packets of the next new connection never suffer loss.
  - **100% backwards-compatible** with existing `v1.x` receivers; set `kcp.auto_fec: false` to lock static FEC.
- **In-Flight-Aware Multi-Pipe Striping (`stripe_conns: 2–8`)**: Transparently bonds `N` independent Fake-TCP + KCP tunnels into a single ordered TCP stream, steering 32 KiB chunks away from stalled pipes using real-time KCP in-flight backlog (`txMaxSN - rxUNA`).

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
