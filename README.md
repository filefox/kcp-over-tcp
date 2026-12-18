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
- **Brutal Pacing, Adaptive FEC & Multi-Pipe Striping**: Shared host-level Brutal wire pacer across all client stripe slots with zero-delay ACK bypass, delivery-rate-aware overload self-protection, encrypted bandwidth auto-negotiation, **Adaptive FEC Parity Pruning (`kcp.auto_fec`, default on — saves up to 30% traffic under low loss, 100% backwards-compatible)**, `64 KiB`-aligned multi-pipe striping (`stripe_conns`), and **MPTCP-style opportunistic head-of-line reinjection (`ctrlOpCaps`)**.
- **Zero-Allocation Multi-Core Hot Path (`0 B/op, 0 allocs/op`)**: Assembly `fastcgo` libpcap trampolines (`3.22 ns/op`, 7.3× faster than standard CGO) with lock-free concurrent TX, pure-Go Linux `TPACKET_V3` zero-copy mmap RX static binary, multi-core sharded AEAD decryption, fast authenticated frame parsing, zero-CGO Windows single-file binary dynamically loading Npcap `wpcap.dll`, and pure-Go macOS `/dev/bpf` + `pf` **Demo** client (`CGO_ENABLED=0`, Apple Silicon & Intel).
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

## Single-Thread Performance (`v1.3.0` vs `v1.2.3` vs Direct TCP+TLS)

Pure **`1-stream`** 50 MiB HTTPS downloads from the same isolated client host across 6 evening-peak WAN VPSes (BBR/BBRv3 enabled, `FEC 10/3` + `auto_fec: true`, TLS 1.3 REALITY camouflage):

| Anonymized Node | RTT / Loss | Direct TCP+TLS | `kcp-over-tcp v1.2.3` | `kcp-over-tcp v1.3.0` | `v1.3.0` vs Direct / `v1.2.3` |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **US VPS A** (`1000M`, `stripe: 3`) | `~180ms` / `0%` | `9.79 MB/s` | `25.65 MB/s` (peak `27.53`) | **`23.17 MB/s`** (peak `24.53`) | **`2.4×`** Direct |
| **JP VPS A** (`1000M`, `stripe: 3`) | `~162–197ms` / `13–40%` | `0.17 MB/s` | `11.62 MB/s` (peak `13.87`) | **`13.29 MB/s`** (peak **`14.60`**) | **`79.3×`** Direct / **`+14.4%`** |
| **JP VPS B** (`1000M`, `stripe: 3`) | `~80–83ms` / `20%` | `0.23 MB/s` | `10.67 MB/s` (peak `10.94`) | **`10.45 MB/s`** (peak `10.65`) | **`45.9×`** Direct |
| **HK VPS A** (`312M` Up, `stripe: 3`) | `~36–41ms` / TCP QoS | `0.06 MB/s` | `5.62 MB/s` (peak `8.01`) | **`12.53 MB/s`** (peak **`12.64`**) | **`203.8×`** Direct / **`+123.0%`** |
| **HK VPS B** (`287M` Up, `stripe: 3`) | `~24–33ms` / TCP QoS | `0.19 MB/s` | `9.48 MB/s` (peak `9.61`) | **`6.87 MB/s`** (peak `7.25`) | **`36.8×`** Direct |
| **HK VPS C** (`200M`, `stripe: 1`) | `~39–48ms` / `7–27%` | `0.37 MB/s` | `12.12 MB/s` (peak `12.83`) | **`13.80 MB/s`** (peak **`14.27`**) | **`36.9×`** Direct / **`+13.9%`** |

In controlled same-host `netns` A/B tests (`stripe: 3`, `FEC 10/3`, TLS 1.3 + `aes-256-gcm`), **`v1.3.0`** improves `fastcgo` single-thread throughput by **`+28.0%`** at `80ms RTT / 15% bidirectional loss` (`27.09 → 34.68 MB/s`, peak `38.38 MB/s`) and improves both `static TPACKET_V3` (`+14.4%`) and `fastcgo` (`+8.5%`) at `160ms RTT / 15% bidirectional loss` (`600M`, `8192` window). Full tables and micro-benchmarks: **[docs/benchmarks.md](docs/benchmarks.md)**.

---

## Single-Thread Performance in `v1.3.2` (Direct TCP+TLS Reference)

`v1.3.2` adds a hybrid **BBR/Brutal auto-tuner** (`kcp.auto_tune`, default on in `brutal` mode), a strict-FIFO RX path with a 16 MB ring for high-BDP links, RTT-aware KCP `interval` / window sizing, KCP admission-bucket alignment with the wire pacer, policer-knee detection with monotonic back-off, and an adaptive FEC floor that prevents re-zeroing parity right after real loss. It is wire-compatible with `v1.3.0` / `v1.3.1` peers.

Pure **`1-stream`** results, `256 MiB` single download, server pinned to 1 vCPU:

| Scenario | Direct TCP+TLS | `kcp-over-tcp v1.3.2` |
| :--- | ---: | ---: |
| `netns`, `180ms RTT / 0% loss / 1 Gbps` (`600M->1000M`, `stripe: 1`, `FEC 10/3`) | `73.2 MB/s` (BBR) | **`46.9 MB/s`** avg (peak `51.8`) |
| Live US VPS (`~178ms RTT`, `600M`, `stripe: 3`) | `48.0–51.6 MB/s` | **`35.2–40.3 MB/s`** |

On lossy links (`netns` `160ms RTT / 15% bidirectional loss`) `v1.3.2` keeps `v1.3.0`-class throughput (`~20–25 MB/s` avg).

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks (`v1.3.0` vs `v1.2.3`)](docs/benchmarks.md)** | Single-thread (`1-stream`) WAN & controlled `netns` A/B comparison (`v1.3.0` vs `v1.2.3` vs Direct TCP+TLS), Adaptive FEC savings, and micro-benchmarks |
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
