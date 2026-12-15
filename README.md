<div align="center">

# kcp-over-tcp

**High-Performance KCP-over-FakeTCP Proxy with Xray-Style TLS 1.3 Camouflage, Zero-Alloc Packet Pipeline, and `fastcgo` Assembly Trampolines**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)](#build-from-source)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20SOCKS5%20%7C%20Forward-success)](#openclash--mihomo-integration)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (fast ARQ + optional Reed-Solomon FEC) inside a **stateful Fake-TCP** transport with **Xray REALITY-style TLS 1.3 camouflage**, enabling low-latency, high-throughput proxy connections over high-loss WAN links and UDP-throttled networks without suffering TCP-over-TCP meltdown or kernel `RST` storms.

## Key Features

- **Stateful Fake-TCP NAT Traversal & L3/L4 Header Camouflage**: Simulates real TCP 3-way handshakes (`SYN` / `SYN-ACK` / `ACK` with `MSS=1460`, `SACKPerm`, `Window Scale=7`), advances `seq`/`ack` using RFC 1982 wrap-around arithmetic, uses dynamic `PSH` flags (bursts send pure `ACK`), naturally varying TCP receive `Window`, randomized initial `IP ID`, jittered NAT keepalives (`0.75×–1.50×`), and graceful `FIN|ACK` teardown without adding Fake-TCP-level retransmission or head-of-line blocking.
- **Xray REALITY-Style TLS 1.3 Camouflage**:
  - **1-RTT Authenticated Handshake & Realistic Flight Volume**: Sends modern Chrome 125+ / Firefox / Safari TLS 1.3 `ClientHello` frames (including `SCT`, Brotli `compress_certificate`, `ALPS`, randomized Chrome extension order, and 517B RFC 7685 `padding`; verified parseable by Go stdlib `crypto/tls`) embedding ephemeral **X25519** keys in `key_share`, nonces in `Random`, and PSK HMAC-SHA256 authentication inside the 32-byte `SessionID`. The server responds with a realistic ~3–4 KB multi-segment `ServerHello + CCS + Encrypted Cert` flight (while still authenticating in 1-RTT on Segment 1) followed by client `CCS + Finished`.
  - **Active-Probe REALITY Fallback (`tls.fallback_addr`)**: Unauthenticated scanners, wrong PSKs, and disallowed SNIs are transparently relayed to a real HTTPS origin (auto-defaulting to `server_names[0]:443`, e.g. `www.microsoft.com:443`), returning authentic X.509 certificates and HTTPS responses with clean `FIN|ACK` teardown instead of acting as a blackhole (0% overhead on authenticated proxy traffic).
  - **Virtual Multi-Segment TLS 1.3 Records + QUIC-Style Header Protection**: Bulk bursts emit realistic 5–10 KB multi-segment `17 03 03` TLS Application Data headers with subsequent packets omitting redundant 5B headers (saving bandwidth while remaining independently decryptable per packet with zero HoL under loss), plus `AES-256(hpKey, AEADTag)` counter masking and an RFC 6479 8128-packet anti-replay window.
- **Zero-Allocation Hot Path (`0 B/op, 0 allocs/op`)**:
  - Pooled `[1600]byte` buffers with 54-byte L2/L3/L4 header templates seal AEAD ciphertext directly in-place and compute incremental RFC 1071 checksums without `gopacket.SerializeLayers` / `gopacket.NewPacket`.
  - **Assembly `fastcgo` Trampolines** (`linux/amd64`, zero `//go:linkname`): Cuts C call overhead from `23.85 ns/op` down to **`3.19 ns/op` (7.5× faster)** for `libpcap` `pcap_sendpacket` and non-blocking `pcap_next_ex` (with `unix.Poll` backoff when idle).
  - **Pure-Go Zero-CGO Linux Backend**: Native `AF_PACKET` + kernel cBPF (`CGO_ENABLED=0`) with ~25–36% lower memory usage and zero `.so`/glibc dependencies.
  - **Zero-CGO Windows Npcap Backend**: Dynamically loads `C:\Windows\System32\Npcap\wpcap.dll` at runtime (`CGO_ENABLED=0`), automatically maps physical NIC IPv4 to `\Device\NPF_{GUID}`, and bypasses Clash TUN/Wintun virtual adapters.
- **Brutal Wire Pacing, Auto-Negotiation & Single-Stream Multi-Pipe Striping (`mode: brutal`, `stripe_conns`)**:
  - **Loss-Compensated Wire Pacer + Overload Self-Protection**: Inspects KCP/FEC headers in real time to bypass pure ACK packets (zero extra ACK latency), estimates live loss via `PUSH` sequence numbers, paces aggregate per-IP traffic (`1.08 × target × fecFactor / (1 - loss)`), and automatically steps down gently if sustained `>55%` loss indicates a hard-port policer collapse (then smoothly ramps back up once loss drops below `32%`).
  - **Encrypted Bandwidth Negotiation (`CtrlMagic 0x03`)**: On tunnel connect, client and server automatically negotiate `min(server_mbps, client_mbps)` per client IP (default `250 Mbps`, optional — never required to configure manually) while remaining 100% backwards-compatible with older binaries.
  - **Adaptive FEC Parity Pruning (`kcp.auto_fec`, enabled by default)**: Dynamically prunes redundant Reed-Solomon parity shards before encryption/transmission based on live loss (`<1%` → `10/0` saving full **30%** wire traffic & CPU, `1–5%` → `10/1`, `5–14%` → `10/2`, `≥14%` → instant `10/3`), using fast scale-up (250–500ms) / slow step-down (~4s per shard) hysteresis while dynamically syncing Brutal's `fecFactor` — **100% backwards-compatible** with existing peers.
  - **In-Flight-Aware Multi-Pipe Striping (`stripe_conns: 2–8`)**: Transparently bonds `N` independent Fake-TCP+KCP sessions into a single ordered TCP stream, routing 32 KiB frames away from stalled pipes using real-time KCP in-flight backlog (`txMaxSN - rxUNA`) to multiply single-thread throughput on high-loss links while remaining 100% backwards-compatible with un-striped clients (`0x01` vs `0x02`).
- **Multi-Protocol Inbounds & Clash / OpenClash Ready**:
  - Native **VLESS v0** (TCP + UDP, UUID auth, zero double encryption), **SOCKS5** (RFC 1928/1929 `CONNECT` + `UDP ASSOCIATE`), and transparent **TCP Port Forwarding**.
  - Single-process **multi-endpoint** client with built-in HTTP server exporting `/clash.yaml` (standalone profile with anti-loop `DIRECT` rules), `/merge.yaml` (override snippet for existing subscriptions), and `/proxies.yaml` (`proxy-providers` fragment).

## Architecture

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
  Brutal Wire Pacer (Per-IP Shared Token Bucket + Zero-Delay ACK Bypass)
        │                                                          ▲
        ▼                                                          │
  AEAD (AES-256-GCM / ChaCha20) + AES-HP + 8128-Packet Anti-Replay + TLS 1.3 Camouflage
        │                                                          ▲
        ▼                                                          │
  Stateful Fake-TCP (Zero-Copy 54B Headroom Frame Pool + ClientMux / 4-Tuple Demux)
        │ (Eth + IPv4 + TCP L2 Frames)                             ▲
        ▼                                                          │
  fastcgo libpcap / Npcap / AF_PACKET ◄═══ Internet (Fake-TCP) ══► fastcgo libpcap / AF_PACKET
  (+ nftables / iptables / netsh RST suppression)            (+ nftables / iptables)
```

## Benchmarks (`v1.2.1`)

### Micro-Benchmarks (1350B payload, `x86_64`)

| Operation | Latency | Memory / Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IPv4+TCP + Checksums) | `399.3 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | `346.6 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSealOpenAESGCM` (TLS 1.3 Record + AES-HP + AEAD) | `608.3 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` vs **`BenchmarkFastCGO`** | `23.85 ns/op` → **`3.19 ns/op`** | `0 B/op`, `0 allocs/op` (**7.5× faster**) |

### `fastcgo + libpcap` vs Pure-Go `AF_PACKET` (`mode: brutal`, `4096` wnd, TLS 1.3 + `aes-256-gcm`, Single-Thread)

| Scenario (`netns`, `x86_64`) | `fastcgo + libpcap` | Pure-Go `AF_PACKET` | Notes |
| :--- | :---: | :---: | :--- |
| **Max Throughput** (0% loss, 0ms RTT, no FEC, 256 MiB) | `178.58 MB/s` (RSS `40.0 MB`) | **`189.66 MB/s`** (RSS **`29.0 MB`**) | Pure-Go **`-27.5%`** RAM |
| **Encrypted + FEC 10/3** (0% loss, 20ms RTT, 128 MiB) | **`140.48 MB/s`** (peak **`153.93 MB/s`**, RSS `44.2 MB`) | `119.19 MB/s` (RSS **`35.0 MB`**) | `fastcgo` **`+17.9%`** throughput; Pure-Go **`-20.8%`** RAM |
| **High-Loss Single-Thread** (20% bidirectional loss, 150ms RTT, `stripe_conns: 3`, 32 MiB) | **`10.35 MB/s`** (RSS `74.8 MB`) | `9.94 MB/s` (warm **`11.52 MB/s`**, RSS **`59.8 MB`**) | Pure-Go **`-20.1%`** RAM |

### Single-Thread (`1-Stream`) Real-World WAN Benchmarks (`kcp-over-tcp v1.2.1` vs Direct TCP+TLS BBR)

All WAN tests below were run back-to-back from the same client host across the exact same 5 VPSes (all with Linux BBR / BBRv3 enabled), measuring **pure single-thread (`1-stream`)** 50 MiB HTTPS downloads (`v1.2.1` with TLS 1.3 REALITY-style camouflage, `FEC 10/3`, `4096` window, `mode: brutal`, per-IP shared bucket + bandwidth negotiation + overload self-protection):

| Anonymized Node (Port / Link) | RTT / Loss | Direct TCP+TLS (BBR) | `kcp-over-tcp v1.2.1` | Single-Thread Speedup |
| :--- | :---: | ---: | ---: | ---: |
| **JP VPS A** (`1000M`, BBRv3, `stripe: 3`) | `~169ms` / `6.7%` | `4.49 MB/s` (peak `8.71 MB/s`) | **`15.93 MB/s`** (peak **`20.54 MB/s`**) | **`3.6×`** |
| **JP VPS B** (`1000M`, BBRv3, `stripe: 3`) | `~74ms` / `6.7%` | `0.28 MB/s` (peak `0.35 MB/s`) | **`11.82 MB/s`** (peak **`13.20 MB/s`**) | **`41.9×`** |
| **HK VPS A** (`312M` Up, BBR, `stripe: 3`) | `~44ms` / TCP QoS | `0.14 MB/s` (peak `0.15 MB/s`) | **`12.70 MB/s`** (peak **`13.45 MB/s`**) | **`91.0×`** |
| **HK VPS B** (`287M` Up, BBR, `stripe: 3`) | `~36ms` / TCP QoS | `0.70 MB/s` (peak `0.98 MB/s`) | **`7.60 MB/s`** (peak **`7.94 MB/s`**) | **`10.8×`** |
| **HK VPS C** (`200M`, BBR, `stripe: 1`) | `~34ms` / `13.3%` | `0.91 MB/s` (peak `1.20 MB/s`) | **`13.30 MB/s`** (peak **`14.62 MB/s`**) | **`14.6×`** |

### How to Calculate `kcp.bandwidth_mbps` (Recommended Sizing Formula)

`bandwidth_mbps` is **NOT** the VPS datacenter NIC speed reported by a local Speedtest (e.g., 4.5 Gbps inside Tokyo). It is the **target goodput** fed into the Brutal wire-rate compensator:

```text
ActualWireRate = bandwidth_mbps × FEC_Factor × 1.08 / (1 - min(loss, brutal_max_loss))
```

- With default `FEC 10/3` (`FEC_Factor = 1.30`), actual packets put on the wire are **`1.4×` at 0% loss** and up to **`2.8×` at 50% loss** (`brutal_max_loss = 0.50`).
- Every proxy path has **three independent bottlenecks**, and `bandwidth_mbps` must match the **narrowest** one:

```text
PathBottleneck = min(VPS_Upload_Port, Local_Broadband_Down, Cross_Border_ISP_Route)
```

> **Why a 4.5 Gbps VPS should NOT use `bandwidth_mbps: 4500`**: A local Speedtest on the VPS only measures its datacenter NIC (`VPS_Upload_Port`). If the cross-border ISP exit (`Cross_Border_ISP_Route`) only passes ~300–500 Mbps of raw wire packets, setting `bandwidth_mbps: 4500` floods the border router at multi-gigabit line rate, causing >90% tail-drop and severe KCP RTO storms that **cut single-thread speed in half**.

#### Lightweight Bandwidth Sizing Script (`scripts/bench-bandwidth.sh`)

> **Low-Traffic & Metered-VPS Friendly**: Not sure what `bandwidth_mbps` to configure? Run the built-in zero-dependency helper [scripts/bench-bandwidth.sh](scripts/bench-bandwidth.sh). All modes default to minimal transfer sizes (**never runs heavy 200–400 MiB Ookla speedtests unless explicitly requested**) so pay-per-GB and 20 Mbps VPSes waste almost zero traffic:

```bash
# 1. On your VPS (~3 MiB on <=60M small VPSes; ~43 MiB burst-drain + steady-state on >60M VPSes vs 300+ MiB speedtest):
#    Measures true sustained VPS upload port & prints recommended bandwidth_mbps, stripe_conns, burst & deploy command
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500

# 2. On your client (read-only, ~4 MiB default): measure live ICMP RTT/loss + single-thread HTTPS speed
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. On your Linux client: low-traffic inflection sweep (~4 MiB/step, auto early-stops at plateau/drop,
#    always restores config on exit/Ctrl-C; presets: small | medium | large):
#    Note: temporarily set server bandwidth_mbps >= max tested rate because v1.2+ negotiates min(server, client)
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small   # 20M small VPS (~12-16 MiB total); for 1G VPS use --preset large --size-mb 6
```

#### Step-by-Step Sizing Formula

1. **Zero-Config Default (Recommended for Most Users)**:
   Leave `bandwidth_mbps` at the built-in default (**`250`**). Client and server automatically negotiate `min(server_mbps, client_mbps)` per client IP, and Brutal overload self-protection automatically backs off if a hard-capped port collapses.
2. **Small / Hard-Capped Port VPS (`VPS_Upload_Port ≤ 350 Mbps`, e.g. 20M / 200M / 300M)**:
   Run `./scripts/bench-bandwidth.sh server` (~3 MiB) to confirm real upload speed, then apply:
   ```text
   Recommended bandwidth_mbps ≈ min(VPS_Upload_Port, Local_Broadband_Down) × K
   ```
   - **20M–50M Small-Bandwidth / Lossy / Metered VPS**: Use `K = 0.65 – 0.75` (e.g., **20M port** with `FEC 10/3` → **`12–14`**), set **`stripe_conns: 1`** (prevents multi-pipe contention on narrow pipes), **`brutal_max_loss: 0.30`**, **`brutal_burst_kb: 16`**, and `sndwnd/rcvwnd: 1024`. On strict metered plans, switching to `FEC 10/2` or `FEC 0/0` saves 20%–30% overhead traffic.
   - **200M–300M High-Loss with `FEC 10/3`**: `K = 0.70 – 0.80` (leaves room for FEC + retransmits inside hard policers; e.g., `200M` hard cap → **`140`**, `285M` port → **`220`**).
   - **200M–300M Clean Low-Loss or `FEC 0/0`**: `K = 0.85 – 0.95` (e.g., `200M` clean port → **`200`** with `stripe_conns: 1`; `312M` port → **`300`**).
3. **Large-Port VPS (`VPS_Upload_Port ≥ 1000 Mbps`, Cross-Border Route Limited)**:
   Because `Cross_Border_ISP_Route` cannot be measured by a local VPS Speedtest, run `--preset large` sweep to locate the **inflection point** in ~1 minute:
   - The script automatically early-stops as soon as 1-thread speed plateaus or dips (e.g., `300–500` plateau & `800` drops → pick **`400`**; climbs through `600` & `800` dips → pick **`600`**).

| Typical Scenario | `VPS_Upload_Port` | Recommended `bandwidth_mbps` | Recommended `stripe_conns` / Notes |
| :--- | :---: | :---: | :--- |
| **Default / Unknown** | Any | **`250`** (default, auto-negotiated) | `3` |
| **20M–50M Small Port (Lossy / Metered)** | `20 – 50 Mbps` | **`12 – 35`** (20M → **`14`**) | **`1`** (`burst: 16`, `max_loss: 0.30`, optional `FEC 0/0` to save traffic) |
| **200M Hard-Capped Port (Lossy / Clean)** | `200 Mbps` | **`140`** (lossy) / **`180–200`** (clean) | `3` (lossy) / `1` (clean) |
| **300M Port (High Loss / Asymmetric)** | `280 – 312 Mbps` | **`220 – 300`** | `3` |
| **1G / 10G Port (Severe Evening Loss)** | `≥ 1000 Mbps` | **`300 – 450`** | `3` |
| **1G / 10G Port (Good Cross-Border Route)** | `≥ 1000 Mbps` | **`500 – 700`** | `3` |

> **Rule of Thumb**: On the **server**, set `bandwidth_mbps` to the node's own sweet spot (`min(VPS_Upload_Port, Cross_Border_Route)`); on the **client**, set it to your local broadband downlink (or leave default `250`). Both ends automatically negotiate `min(server, client)` per IP.

---

## Quick Start (One-Click Deployment)

> **Download Prebuilt Releases**: Download the release archive for your platform from **GitHub Releases** (no Go toolchain required — archives include prebuilt binaries, `scripts/deploy.sh`, and `scripts/bench-bandwidth.sh`. `git clone` contains source code only; see [Build From Source](#build-from-source) if you prefer compiling yourself).

### 1. Deploy Server (Linux)

> **Tip**: `deploy.sh` auto-detects the bundled prebuilt binaries inside the extracted release archive and integrates the lightweight bandwidth sizing test. Interactive installs prompt whether to test bandwidth when `--bandwidth` is omitted (Enter skips with 0 test traffic and uses the `250 Mbps` default), or pass `--auto-bandwidth` to auto-measure and apply recommended settings immediately. You can also run `./scripts/deploy.sh bench server` standalone at any time.

```bash
# 1) Download latest release archive (x86_64; for ARM64 use kcp-over-tcp-linux-arm64.tar.gz)
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) Deploy server (auto-selects bundled kcp-over-tcp-fastcgo; prompts [y/N] for bandwidth test)
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3

# Optional: auto-measure bandwidth & configure (~3 MiB on <=60M VPSes, ~43 MiB on >60M; supports --bench-detailed)
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3 --auto-bandwidth

# Optional: zero-dependency static binary (for older glibc < 2.32 / Alpine / low RAM; auto-selects kcp-over-tcp-static)
sudo ./scripts/deploy.sh server --no-cgo --port 40443 --sni www.microsoft.com --fec 10/3
```

### 2. Deploy Client / OpenClash Gateway (Linux)

After downloading and extracting the matching Linux release archive on your client / soft-router host:

```bash
# Uses defaults (--bandwidth 250 --stripe 3); both flags are optional
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<PSK_FROM_SERVER>" \
  --sni www.microsoft.com \
  --fec 10/3 \
  --vless-port 10811 \
  --clash-port 18080
```

Check status or uninstall cleanly at any time:

```bash
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

### 3. Deploy Client on Windows (No Linux / No Soft Router) + Clash

Download and extract `kcp-over-tcp-windows-amd64.zip` from **GitHub Releases**, double-click **`一键安装.bat`** (interactive wizard), or run PowerShell inside the extracted directory (auto-elevates via UAC while preserving all CLI parameters, supports `-Hosts` as an alias for `-ServerAddr`, and defaults to `mode: brutal` + `stripe_conns: 3`):

```powershell
# Interactive wizard (installs Npcap if missing, registers auto-start background task, launches Clash import)
.\install-windows.ps1

# Non-interactive multi-node install + one-click Clash Verge Rev / Mihomo Party import (single line)
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<PSK_FROM_SERVER>" -SNI "www.microsoft.com" -OpenClash

# Check running status / logs or uninstall cleanly
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

Once started, `kcp-over-tcp.exe` dynamically loads Npcap (`wpcap.dll`, zero CGO build), automatically bypasses Clash TUN/Wintun virtual adapters to bind your physical Ethernet/Wi-Fi NIC, installs Windows Firewall RST-suppression rules (`--auto-firewall`), and serves three local Clash URLs:

| Endpoint | Use Case |
| :--- | :--- |
| `http://127.0.0.1:18080/clash.yaml` | **Standalone Clash Profile** — paste directly into Clash Verge Rev / Mihomo Party / FlClash (includes `proxy-groups` and `IP-CIDR,<VPS_IP>/32,DIRECT,no-resolve` anti-loop rules safe for TUN mode) |
| `http://127.0.0.1:18080/merge.yaml` | **Merge into Existing Subscription** — paste into Clash Verge Rev / Mihomo Party Merge/Override config to add FakeTCP nodes + anti-loop `prepend-rules` to your existing subscription |
| `http://127.0.0.1:18080/proxies.yaml` | **Pure `proxy-providers` Fragment** — for OpenClash or custom Mihomo configs |

---

## Build From Source

```bash
git clone https://github.com/filefox/kcp-over-tcp.git && cd kcp-over-tcp

# 1. Linux with fastcgo assembly + libpcap (recommended; requires libpcap-dev & gcc)
CGO_ENABLED=1 go build -tags pcap -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 2. Linux pure-Go static binary (zero CGO, uses native AF_PACKET + kernel cBPF)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp ./cmd/kcp-over-tcp

# 3. Windows amd64 single-file binary (ZERO CGO, dynamically loads Npcap wpcap.dll at runtime — no MinGW/Npcap SDK required!)
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o kcp-over-tcp.exe ./cmd/kcp-over-tcp

# Run full unit, crypto, Fake-TCP, KCP/smux, SOCKS5, VLESS & E2E test suite
go test -tags pcap ./... -race
```

---

## OpenClash / Mihomo Integration

See [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) for a multi-endpoint gateway configuration.

### Option A: `proxy-providers` Subscription URL (Recommended)

Enable `clash_provider` in `client.yaml` (or run `kcp-over-tcp clash-provider -c client.yaml`), then add a provider in OpenClash / Mihomo:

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

### Option B: Direct Node / `dialer-proxy` Chaining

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

  # Optional: accelerate any existing landing node over KCP-FakeTCP
  - name: "landing-via-kcp"
    type: vless
    server: landing.example.com
    port: 443
    uuid: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    udp: true
    dialer-proxy: "kcp-faketcp-vless"
```

---

## Firewall & Kernel `RST` Suppression

Because `kcp-over-tcp` injects raw TCP frames below the OS network stack, the host OS firewall **must** drop incoming Fake-TCP packets before the kernel stack sees them (otherwise the kernel emits `RST` and tears down NAT state).

By default, `kcp-over-tcp` **never mutates host firewall rules** unless `--auto-firewall` is explicitly passed (which installs scoped rules on startup and cleans them up on `SIGINT`/`SIGTERM`). You can print exact rules for manual inspection or installation:

```bash
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend nftables
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend iptables
./kcp-over-tcp firewall-rules -c configs/client.example.yaml --os windows --backend netsh
```

> **Windows Clients**: Ensure **Npcap** is installed and **Windows Defender Firewall is enabled** (stealth mode) so WFP drops incoming packets before `tcpip.sys` can generate `RST`.

---

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server with TLS 1.3 SNI allowlist (`server_names`) and optional FEC
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5 client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash `proxy-providers` HTTP server
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop (no soft router) multi-endpoint VLESS + Clash Verge Rev / Mihomo Party config

## License

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see the [LICENSE](LICENSE) file for full details.
