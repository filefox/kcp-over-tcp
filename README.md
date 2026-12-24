<div align="center">

# kcp-over-tcp

**High-Performance IPv4/IPv6 KCP-over-FakeTCP Proxy with TLS 1.3 Camouflage, Kernel-Native `:443` Port Sharing, Adaptive FEC & Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#quick-start)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (ARQ + adaptive Reed-Solomon FEC) inside a **stateful Fake-TCP** transport over **IPv4 / IPv6** with **Xray REALITY-style TLS 1.3 camouflage**, avoiding TCP-over-TCP meltdown and kernel `RST` storms on high-loss or UDP-throttled links.

## Key Features

- **Dual-Stack Fake-TCP Transport**: Full 3-way handshake, RFC 1982 `seq`/`ack`, dynamic window/`PSH`, jittered keepalive, and AEAD-authenticated graceful close (`KFIN`). Supports native IPv4/IPv6 and mixed multi-endpoint gateways with automatic route/NDP MAC discovery and OS RST suppression (`nftables` / `iptables` / `netsh` / `pf`).
- **Kernel-Native Port Sharing (`share_port: true`, default on Linux `:443`) & Multi-Port (`listen_ports`, `v1.6.2`)**: Pure-Go `NFQUEUE` (`--queue-bypass`) + `conntrack mark` lets `kcp-over-tcp` share `:443` with existing Caddy / Nginx / Xray services. Unauthenticated traffic stays on the kernel TCP stack; set `share_port: false` (or `--no-share-port`) for standalone raw-table mode, and optionally add `listen_ports` for single-process multi-port listening (auto-splitting shared `NFQUEUE` vs. dedicated RST-drop listeners).
- **Domain `server_addr` & Periodic DNS Hot-Switch (`v1.6.1`)**: Client `server_addr` accepts `domain:port`, bare `domain` (defaults to `:443`), bare IP (defaults to `:443`), `IPv4:port`, or `[IPv6]:port`. Domain endpoints are probed every `dns_refresh_interval` (default `60s`) with round-robin anti-flap and failure resilience; IP changes hot-switch `rawlink`, firewall rules, tunnel pools, and Clash anti-loop rules automatically.
- **TLS 1.3 Camouflage & Active-Probe Fallback**: Chrome 155 `ClientHello` fingerprint, 1-RTT X25519 + PSK auth, realistic multi-segment `ServerHello` / `17 03 03` record framing, 8128-packet anti-replay window, and transparent fallback (`tls.fallback_addr`) for scanners.
- **Brutal Pacing, Hybrid `auto_tune`, Adaptive FEC & Auto-Stripe (`v1.6.2`)**: Real-time **BBRv3 / PCC Vivace / GCC Trendline / Diurnal Careful Resume** bandwidth tuning (adapts across daytime vs. evening-peak loss, flat-RTT policers & BGP RTT shifts), `min(server, client)` bandwidth & `max_bandwidth_mbps` negotiation, zero-compute dynamic FEC (`0%–95%`, `kcp.auto_fec` default on, with `ext-loss` rollback), Type-II RS-HARQ repair, and loss/bandwidth/RTT-adaptive `stripe_conns: auto` (`1` pipe when interactive, scaling `1..8` under bulk loss or under-utilized high-RTT links).
- **Low-Overhead Pipeline & Clash Integration**: Zero-alloc `kcp-go` fast paths, `SYS_SENDMMSG`, in-place AEAD (`aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`), shared per-NIC `RawLink` + `ClientMux`, `fastcgo` / static `TPACKET_V3` / Windows Npcap / macOS `/dev/bpf` (Demo), plus VLESS, HTTP, SOCKS5, TCP Forward, and `/clash.yaml` `/merge.yaml` `/proxies.yaml`.

---

## Quick Start

Download prebuilt archives from **[GitHub Releases](https://github.com/filefox/kcp-over-tcp/releases/latest)** (source build instructions: [docs/architecture.md](docs/architecture.md#build-from-source)).

### 1. Server (Linux)

```bash
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# Default: listen [::]:443 with share_port: true (coexists with Caddy/Nginx/Xray)
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com

# Optional flags:
#   --auto-bandwidth     Measure upload and auto-set bandwidth_mbps / burst
#   --no-share-port      Dedicated port using legacy raw-table RST suppression
#   --no-cgo             Use static AF_PACKET binary (for glibc < 2.32 / Alpine)
```

> Set `kcp.max_bandwidth_mbps` on both server and client to match your actual port ceiling (e.g., `200`, `300`, `1000`, `2500`) to avoid over-probing on hard-capped links.

### 2. Client / OpenClash Gateway (Linux)

```bash
# Supports domain (default :443), domain:port, IPv4:port, or [IPv6]:port
sudo ./scripts/deploy.sh client \
  --server node.example.com \
  --psk "<PSK_FROM_SERVER>" \
  --sni www.microsoft.com \
  --name jp \
  --vless-port 10811 \
  --clash-port 18080

# Append more servers to the same process (mixed IPv4/IPv6/domain, per-node PSK/SNI)
sudo ./scripts/deploy.sh client --append --server '[2001:db8::20]:443' --psk "<SECOND_PSK>" --name hk

# Manage
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

For local SOCKS5/HTTP only (no Clash), pass `--socks5-port 1080 --http-port 10821 --vless-port "" --clash-port ""`.

### 3. Client on Windows + Clash

Extract `kcp-over-tcp-windows-amd64.zip` and double-click **`一键安装.bat`**, or run PowerShell:

```powershell
.\install-windows.ps1 -ServerAddr "jp=jp.example.com,hk=203.0.113.20:443" -PSK "<PSK>" -SNI "www.microsoft.com" -OpenClash
.\install-windows.ps1 -Append -ServerAddr "sg=[2001:db8::30]:443" -PSK "<SECOND_PSK>"
.\install-windows.ps1 -Status
.\install-windows.ps1 -Uninstall
```

Local Clash URLs: `http://127.0.0.1:18080/clash.yaml`, `/merge.yaml`, `/proxies.yaml`.

### 4. Client on macOS (Demo — Untested on Real Mac)

Extract `kcp-over-tcp-darwin-arm64-demo.tar.gz` (or `amd64`), client-only, requires `sudo`:

```bash
sudo ./install-macos.sh --hosts "jp=jp.example.com,hk=203.0.113.20:443" --psk "<PSK>" --open-clash
sudo ./install-macos.sh status
sudo ./install-macos.sh uninstall
```

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks & Version History](docs/benchmarks.md)** | Loss sweeps, peak throughput, CPU/RAM & scaling baselines |
| **[Architecture & Build Guide](docs/architecture.md)** | Protocol design, Fake-TCP / TLS 1.3 / FEC internals, source builds |
| **[Bandwidth Sizing & Auto-Tuning](docs/bandwidth-tuning.md)** | `bandwidth_mbps` / `max_bandwidth_mbps`, hybrid day/night `auto_tune` & `bench-bandwidth.sh` |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo setup & OS RST-suppression rules |

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (`share_port: true`, `[::]:443`, TLS 1.3, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5/HTTP client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop + Clash
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS desktop (Demo) + Clash

## License

**AGPL-3.0** — see [LICENSE](LICENSE).
