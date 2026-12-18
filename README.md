<div align="center">

# kcp-over-tcp

**High-Performance KCP-over-FakeTCP Proxy with Xray REALITY-Style TLS 1.3 Camouflage, Adaptive FEC, Zero-Alloc Pipeline & Cross-Platform Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#quick-start-one-click-deployment)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (fast ARQ + adaptive Reed-Solomon FEC) inside a **stateful Fake-TCP** transport with **Xray REALITY-style TLS 1.3 camouflage**, delivering high single-thread throughput and low latency over high-loss WAN links and UDP-throttled networks without TCP-over-TCP meltdown or kernel `RST` storms.

## Key Features

- **Stateful Fake-TCP + L3/L4 Camouflage**: Full 3-way TCP handshake (`SYN`/`SYN-ACK`/`ACK`), RFC 1982 wrap-around `seq`/`ack`, dynamic `PSH` flags & receive window, randomized IP ID, jittered NAT keepalive, and graceful `FIN|ACK` teardown — bypasses ISP UDP QoS without Fake-TCP retransmission or HoL blocking.
- **Xray REALITY-Style TLS 1.3 Camouflage & Active-Probe Fallback**: Chrome 125+ `ClientHello` fingerprint (1-RTT X25519 + PSK auth), realistic 3-segment ~3–4 KB `ServerHello` flight, virtual multi-segment `17 03 03` TLS record framing, 8128-packet anti-replay window, and transparent active-probe fallback (`tls.fallback_addr`, returning real X.509 cert chains & HTTP/2 responses to scanners with 0% hot-path overhead).
- **Brutal Pacing, Adaptive FEC & Multi-Pipe Striping**: Shared host-level Brutal wire pacer across all client stripe slots with zero-delay ACK bypass, delivery-rate-aware overload self-protection, encrypted bandwidth auto-negotiation, **Zero-Compute Adaptive FEC Parity Skip (`kcp.auto_fec`, default on — skips Reed-Solomon encoding entirely when pruned to 0% while auto-restoring full 30% protection after 12s idle)**, `64 KiB`-aligned multi-pipe striping (`stripe_conns`), and **MPTCP-style opportunistic head-of-line reinjection (`ctrlOpCaps`)**.
- **Low-CPU, Low-RAM Zero-Allocation Pipeline (`0 B/op, 0 allocs/op`)**: Patched `O(1)` `parse_ack` / `O(K+N)` batched `parse_fastack` + `IKCP_FLUSH_NEW` fast send path + zero-map fixed-ring `fecDecoder`; Linux `SYS_SENDMMSG` batch TX + `PACKET_QDISC_BYPASS`; 64-bit hardware-carry IPv4/TCP checksum (`3.3×` faster); `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` with batched sealing, in-place AEAD decryption, and lock-free RX hot path; per-interface shared `RawLink` + `ClientMux` across multi-endpoint gateways (`-67%` RAM) with adaptive `GOMEMLIMIT`; assembly `fastcgo` (`3.17 ns/op`, 8.1× faster than CGO), pure-Go Linux `TPACKET_V3` static binary, zero-CGO Windows Npcap binary, and pure-Go macOS `/dev/bpf` + `pf` **Demo** client.
- **Native VLESS / HTTP / SOCKS5 / Clash Integration**: Single-process multi-endpoint gateway supporting per-node VLESS, local HTTP/HTTPS (`CONNECT`), SOCKS5, and TCP forward inbounds, plus `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml` for OpenClash, Clash Verge Rev, and Mihomo Party.

---

## Quick Start (One-Click Deployment)

> **Download Prebuilt Releases**: Download the release archive for your platform from **GitHub Releases** (no Go toolchain required — archives include prebuilt binaries, `scripts/deploy.sh`, and `scripts/bench-bandwidth.sh`. For source builds, see [docs/architecture.md](docs/architecture.md#build-from-source)).

### 1. Deploy Server (Linux)

> **Tip**: `deploy.sh` auto-detects bundled binaries inside the extracted release directory and integrates the lightweight bandwidth sizing test (`~3 MiB` on `<=60M` small VPSes, `~43 MiB` on `>60M`). Interactive installs prompt `[y/N]` when `--bandwidth` is omitted (Enter skips with 0 test traffic and uses the safe `250 Mbps` default), or pass `--auto-bandwidth` to auto-tune immediately.

```bash
# 1) Download latest release archive (x86_64; for ARM64 use kcp-over-tcp-linux-arm64.tar.gz)
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) Deploy server (auto-selects kcp-over-tcp-fastcgo; prompts [y/N] for optional bandwidth test)
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3

# Optional: auto-measure steady-state upload & configure optimal bandwidth_mbps / burst
sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec 10/3 --auto-bandwidth

# Optional: zero-dependency static binary (older glibc < 2.32 / Alpine / low RAM; auto-selects kcp-over-tcp-static)
sudo ./scripts/deploy.sh server --no-cgo --port 40443 --sni www.microsoft.com --fec 10/3
```

### 2. Deploy Client / OpenClash Gateway (Linux)

After extracting the matching Linux release archive on your client or soft-router host:

```bash
# Built-in defaults: --bandwidth 250 --stripe 3 (both optional; auto-negotiated with server)
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<PSK_FROM_SERVER>" \
  --sni www.microsoft.com \
  --fec 10/3 \
  --vless-port 10811 \
  --clash-port 18080

# Standalone bandwidth test / status / clean uninstall
./scripts/deploy.sh bench server --fec 10/3
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

### 3. Deploy Client on Windows (No Linux / No Soft Router) + Clash

Download and extract `kcp-over-tcp-windows-amd64.zip` from **GitHub Releases**, double-click **`一键安装.bat`** (interactive wizard), or run PowerShell inside the extracted directory (auto-elevates via UAC while preserving parameters; supports `-Hosts` alias):

```powershell
# Interactive wizard (checks/installs Npcap, registers background task, launches Clash import)
.\install-windows.ps1

# Non-interactive multi-node install + one-click Clash Verge Rev / Mihomo Party import
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<PSK_FROM_SERVER>" -SNI "www.microsoft.com" -OpenClash

# Status & logs / clean uninstall
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

Local Clash URLs exposed automatically: `http://127.0.0.1:18080/clash.yaml` (standalone), `/merge.yaml` (override), `/proxies.yaml` (provider).

### 4. Deploy Client on macOS (Demo — Untested on Real Mac)

> **DEMO Notice**: macOS (`darwin/arm64` Apple Silicon & `darwin/amd64` Intel) support is a **Demo** build cross-compiled with pure Go (`CGO_ENABLED=0`, `/dev/bpfN` + `pf` anchor) and has **not yet been tested on physical Apple hardware**. Client mode only; requires `sudo` for raw `/dev/bpf*` access and `pfctl`.

Download and extract `kcp-over-tcp-darwin-arm64-demo.tar.gz` (Apple Silicon) or `kcp-over-tcp-darwin-amd64-demo.tar.gz` (Intel) from **GitHub Releases**, then run:

```bash
# Interactive or non-interactive LaunchDaemon install + Clash Verge Rev / Mihomo Party import
sudo ./install-macos.sh --hosts "jp=203.0.113.10:40443,hk=203.0.113.20:40443" --psk "<PSK_FROM_SERVER>" --open-clash

# Status & logs / clean uninstall (removes LaunchDaemon and flushes com.apple/kcp-over-tcp pf anchor)
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## Single-Thread Performance & CPU/Memory Efficiency (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS)

`v1.4.0` focuses on **weak 1–2 vCPU servers and low-RAM gateways**: replacing KCP's `O(N²)` ACK/flush scans with `O(1)` `parse_ack` + `O(K+N)` `parse_fastack_batch` + `IKCP_FLUSH_NEW`, sinking `auto_fec` into `fecEncoder` to skip unused Reed-Solomon math, moving `fecDecoder` to a fixed 8-slot ring, adding Linux `SYS_SENDMMSG` batch TX + `PACKET_QDISC_BYPASS`, pooling zero-alloc `WriteBatch` buffers, adding `aes-128-gcm` (10-round AES-NI + AES-128 HP), in-place AEAD decryption, 64-bit checksums (`3.3×` faster), and sharing one `RawLink` + `ClientMux` per interface across multi-endpoint clients (`-67%` RAM).

### Controlled `netns` A/B (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS, `1-stream`, server `GOMAXPROCS=1`)

Same `x86_64` host, TLS 1.3 camouflage, `FEC 10/3` + `auto_fec: true`, `auto_tune: true`:

| Scenario (`1-stream`, Server `1 vCPU`) | Direct TCP+TLS | `v1.3.2` (`aes-256`) | `v1.4.0` (`aes-128`) | `v1.4.0` vs `v1.3.2` |
| :--- | ---: | ---: | ---: | :---: |
| **`40ms` / `0%` loss / `1000M`** (`stripe: 3`) | `86.85 MB/s` | `70.61 MB/s` (`42.6%` CPU) | **`121.53 MB/s`** (`47.5%` CPU) | **`+72.1%` speed**, **`-35%` CPU/GB** |
| **`40ms` / `10%` loss / `600M`** (`stripe: 3`) | `0.10 MB/s` | `68.18 MB/s` (`60.7%` CPU) | **`73.13 MB/s`** (**`33.4%`** CPU) | **`+7.3%` speed**, **`-45.0%` CPU** (`usr -55.6%`) |
| **`160ms` / `15%` bidir loss / `600M`** (`stripe: 3`) | `0.01 MB/s` | `20.04 MB/s` (`31.0%` CPU) | **`24.96 MB/s`** (**`14.4%`** CPU) | **`+24.5%` speed**, **`-53.5%` CPU** (`usr -65.3%`) |
| **`180ms` / `0%` loss / `600M→1000M`** (`256 MiB`, `stripe: 1`) | `17.45 MB/s` | `29.32 MB/s` (`42.0%` CPU) | **`33.87 MB/s`** (**`10.0%`** CPU) | **`+15.5%` speed**, **`-76.2%` CPU** (`usr -86.4%`) |

### Live WAN Single-Thread (`1-stream`, 32 MiB HTTPS, 7 Production VPSes, `aes-128-gcm`)

| Anonymized Node (`1-stream`, 32 MiB) | Direct TCP+TLS | `kcp-over-tcp v1.4.0` (CF / EU) | Peak CPU / RAM vs `v1.3.2` |
| :--- | :---: | :---: | :--- |
| **US VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`28.72`** / **`7.00 MB/s`** (`22×` / `407×`) | — |
| **HK VPS C** (`200M`, 2 vCPU, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`17.36`** / **`5.25 MB/s`** (`13×` / `306×`) | — |
| **HK VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`15.65`** / **`7.43 MB/s`** (`12×` / `432×`) | Server peak CPU **`51.9% → 35.9%`** (**`-31%`**; avg `usr 7.1%`) |
| **JP VPS B** (`1000M`, 2 vCPU, 10% loss, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`11.24`** / **`7.11 MB/s`** (`9×` / `414×`) | Server peak CPU **`79.9% → 31.9%`** (**`-60%`**; `usr -72%`, RSS `-21%`) |
| **JP VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`9.82`** / **`3.45 MB/s`** (`8×` / `201×`) | — |
| **HK VPS B** (`250M`, 2 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`8.03`** / **`3.66 MB/s`** (`6×` / `213×`) | — |
| **US VPS B** (`200M`, 1 vCPU, `static`, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`6.78`** / **`6.24 MB/s`** (`5×` / `363×`) | 7-endpoint Gateway RSS **`304.4 → 100.9 MiB`** (**`-67%`**) |

Full A/B tables, `static` vs `fastcgo` numbers, micro-benchmarks, and historical `v1.3.0`/`v1.2.3` results: **[docs/benchmarks.md](docs/benchmarks.md)**.

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks (`v1.4.0` vs `v1.3.2` vs Direct)](docs/benchmarks.md)** | Single-thread (`1-stream`) `netns` A/B & 7-node live WAN benchmarks, CPU/RAM reduction metrics, Adaptive FEC recovery, and micro-benchmarks |
| **[Architecture & Build Guide](docs/architecture.md)** | System architecture diagram, Fake-TCP / REALITY TLS 1.3 / Brutal / Adaptive FEC protocol deep-dive, and source compilation instructions |
| **[Bandwidth Sizing & Tuning](docs/bandwidth-tuning.md)** | `kcp.bandwidth_mbps` sizing formula, `scripts/bench-bandwidth.sh` (`server` / `probe` / `sweep`), and 20M–50M metered/lossy VPS tuning |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo `proxy-providers` & `dialer-proxy` setup, Windows Clash URLs, and Linux/Windows `RST` suppression firewall rules |

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (TLS 1.3 SNI allowlist, REALITY fallback, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5 client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop multi-endpoint VLESS + Clash Verge Rev / Mihomo Party
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS desktop (**Demo**, untested on real Mac) multi-endpoint VLESS + Clash Verge Rev / Mihomo Party

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
