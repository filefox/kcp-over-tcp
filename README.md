<div align="center">

# kcp-over-tcp

**High-Performance KCP-over-FakeTCP Proxy with Xray REALITY-Style TLS 1.3 Camouflage, Adaptive FEC, Zero-Alloc Pipeline & Cross-Platform Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows-lightgrey)](#quick-start-one-click-deployment)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (fast ARQ + adaptive Reed-Solomon FEC) inside a **stateful Fake-TCP** transport with **Xray REALITY-style TLS 1.3 camouflage**, delivering high single-thread throughput and low latency over high-loss WAN links and UDP-throttled networks without TCP-over-TCP meltdown or kernel `RST` storms.

## Key Features

- **Stateful Fake-TCP + L3/L4 Camouflage**: Full 3-way TCP handshake (`SYN`/`SYN-ACK`/`ACK`), RFC 1982 wrap-around `seq`/`ack`, dynamic `PSH` flags & receive window, randomized IP ID, jittered NAT keepalive, and graceful `FIN|ACK` teardown — bypasses ISP UDP QoS without Fake-TCP retransmission or HoL blocking.
- **Xray REALITY-Style TLS 1.3 Camouflage & Active-Probe Fallback**: Chrome 125+ `ClientHello` fingerprint (1-RTT X25519 + PSK auth), realistic 3-segment ~3–4 KB `ServerHello` flight, virtual multi-segment `17 03 03` TLS record framing, 8128-packet anti-replay window, and transparent active-probe fallback (`tls.fallback_addr`, returning real X.509 cert chains & HTTP/2 responses to scanners with 0% hot-path overhead).
- **Brutal Pacing, Adaptive FEC & Multi-Pipe Striping**: Per-IP shared Brutal wire pacer with zero-delay ACK bypass, encrypted client↔server bandwidth auto-negotiation, hard-policer overload self-protection, **Adaptive FEC Parity Pruning (`kcp.auto_fec`, default on — saves up to 30% traffic under low loss, 100% backwards-compatible)**, and in-flight-aware single-stream multi-pipe striping (`stripe_conns`).
- **Zero-Allocation Hot Path (`0 B/op, 0 allocs/op`)**: Assembly `fastcgo` libpcap trampolines (`3.16 ns/op`, 7.6× faster than standard CGO), zero-CGO pure-Go Linux `AF_PACKET` static binary, and zero-CGO Windows single-file binary dynamically loading Npcap `wpcap.dll`.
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

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks (`v1.2.3`)](docs/benchmarks.md)** | Single-thread (`1-stream`) real-world WAN comparison vs Direct TCP+TLS BBR, Adaptive FEC traffic savings, `fastcgo` vs Pure-Go `AF_PACKET`, and micro-benchmarks |
| **[Architecture & Build Guide](docs/architecture.md)** | System architecture diagram, Fake-TCP / REALITY TLS 1.3 / Brutal / Adaptive FEC protocol deep-dive, and source compilation instructions |
| **[Bandwidth Sizing & Tuning](docs/bandwidth-tuning.md)** | `kcp.bandwidth_mbps` sizing formula, `scripts/bench-bandwidth.sh` (`server` / `probe` / `sweep`), and 20M–50M metered/lossy VPS tuning |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo `proxy-providers` & `dialer-proxy` setup, Windows Clash URLs, and Linux/Windows `RST` suppression firewall rules |

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (TLS 1.3 SNI allowlist, REALITY fallback, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5 client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop multi-endpoint VLESS + Clash Verge Rev / Mihomo Party

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
