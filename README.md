<div align="center">

# kcp-over-tcp

**High-Performance IPv4/IPv6 KCP-over-FakeTCP Proxy: Optional TLS 1.3 Camouflage, `:443` Port Sharing, Adaptive FEC & Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#quick-start)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** inside a **stateful Fake-TCP** transport to avoid TCP-over-TCP meltdown and kernel `RST` interference on high-loss or UDP-throttled links, ideal for low-latency cross-network proxying and Clash gateways.

## Key Features

- **IPv4 / IPv6 Fake-TCP Transport**: Stateful Fake-TCP encapsulation with KCP + Reed-Solomon FEC for stable throughput on lossy or UDP-throttled links.
- **Optional TLS 1.3 Camouflage & Fallback**: Supports `chrome`/`firefox`/`safari` browser fingerprints and active-probe fallback; set `tls.enabled: false` to disable camouflage and send native encrypted frames directly.
- **`:443` Port Sharing & Multi-Port Server**: Linux servers enable `share_port: true` by default to coexist with Caddy / Nginx / Xray on `:443`; add `listen_ports` to listen on multiple ports in a single process.
- **Domain Endpoints & Cross-Platform Clients**: Supports domain `server_addr` (defaulting to `:443` when port is omitted) with periodic DNS refresh across Linux, Windows, and macOS (Demo).
- **Multi-Protocol Inbounds & Clash Integration**: Built-in VLESS, HTTP, SOCKS5, TCP Forward, and Clash subscription endpoints (`/clash.yaml`, `/merge.yaml`, `/proxies.yaml`).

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
#   --auto-bandwidth     Measure upload and write bandwidth_mbps / burst
#   --no-share-port      Disable port sharing and use a dedicated port
#   --no-cgo             Use static AF_PACKET binary (for glibc < 2.32 / Alpine)
```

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

# Append more servers to the same process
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

## Configuration Guide

### Core & Network

| Parameter | Side | Default | Description |
| :--- | :--- | :--- | :--- |
| `mode` | Both | — | Required: `server` or `client` |
| `psk` | Both | — | Required: pre-shared key; must match on server and client |
| `cipher` | Both | `auto` | AEAD cipher: `auto`, `aes-128-gcm`, `aes-256-gcm`, or `chacha20-poly1305` |
| `listen_addr` | Server | `[::]:443` | Primary listen address and port (e.g., `[::]:443`, `0.0.0.0:443`) |
| `listen_ports` | Server | empty | Optional extra listen ports (e.g., `[40443]`) for single-process multi-port mode |
| `share_port` / `share_queue_num` | Server | `true` / `4430` | Linux port sharing and `NFQUEUE` number; set `false` for a dedicated port |
| `server_addr` | Client | — | Server address: bare domain or IP (default `:443`), `domain:port`, `IPv4:port`, or `[IPv6]:port` |
| `dns_refresh_interval` | Client | `60s` | Periodic DNS refresh interval for domain endpoints (skipped for literal IPs) |
| `interface` / `local_ip` / `gateway_mac` | Both | empty | Leave empty for automatic interface, local IP, and gateway MAC discovery |
| `verify_checksum` | Both | `true` | Verify inbound IP/TCP checksums (set `false` only when debugging NIC offload quirks) |
| `keepalive_interval` / `session_timeout` | Both | `20s` / `90s` | NAT keepalive interval and idle session timeout |
| `conn_num` / `stripe_conns` | Client | `1` / `auto` | Connection pool size and striped pipe count; `stripe_conns` accepts `auto`, `1` (single pipe), or `2–8` (fixed) |

### TLS 1.3 Camouflage (`tls.*`)

| Parameter | Side | Default | Description |
| :--- | :--- | :--- | :--- |
| `tls.enabled` | Both | `true` in examples/scripts (`false` if omitted in YAML) | **Set `false` to disable TLS 1.3 camouflage** and send native encrypted Fake-TCP frames (saves 4 bytes of record overhead); **must match on server and client** |
| `tls.sni` | Client | `www.microsoft.com` | SNI sent in TLS `ClientHello` |
| `tls.server_names` | Server | empty | Allowed SNI allowlist; leave empty to allow any valid SNI |
| `tls.fallback_addr` | Server | empty | Active-probe fallback target; defaults to `server_names[0]:443`, set `"none"` to disable |
| `tls.fingerprint` | Client | `chrome` | Browser fingerprint preset: `chrome` (Chrome 155), `firefox` (Firefox 148), or `safari` (Safari 26.3) |
| `tls.alpn` | Client | `["h2", "http/1.1"]` | TLS ALPN list |

Disable TLS 1.3 camouflage (set on both server and client):

```yaml
tls:
  enabled: false
```

### KCP, Bandwidth & FEC (`kcp.*`)

| Parameter | Side | Default | Description |
| :--- | :--- | :--- | :--- |
| `kcp.mode` | Both | `fast2` (`brutal` recommended) | Congestion control mode: `brutal`, `fast3`, `fast2`, `fast`, or `normal` |
| `kcp.bandwidth_mbps` | Both | `0` | Initial target wire rate in Mbps (`0` disables wire pacing) |
| `kcp.max_bandwidth_mbps` | Both | unset | Probe ceiling in Mbps; recommended to match your real port cap (e.g., `200`, `300`, `1000`, `2500`) |
| `kcp.auto_tune` | Both | `true` in `brutal` mode | Set `false` to pin `bandwidth_mbps` without dynamic probing |
| `kcp.mtu` | Both | `1350` | KCP MTU in bytes (must fit 1500B Ethernet minus IPv4/IPv6/TLS/FEC overhead) |
| `kcp.sndwnd` / `kcp.rcvwnd` | Both | `4096` or `8192` in `brutal` (`2048` otherwise) | KCP send and receive window sizes |
| `kcp.data_shards` / `kcp.parity_shards` | Both | `10` / `3` in examples | Base FEC data/parity shards; set both to `0` to disable FEC |
| `kcp.auto_fec` | Both | `true` when FEC is enabled | Set `false` to keep the fixed `data_shards` / `parity_shards` ratio |
| `kcp.fec_memory_path` | Client | auto | Path to FEC/rate memory JSON; set `"none"` to disable persistence |
| `kcp.brutal_burst_kb` / `kcp.brutal_max_loss` | Both | `48` / `0.50` | Brutal token-bucket burst limit (KB) and max loss compensation ratio |

### Client Inbounds & Multi-Endpoint

| Parameter | Description |
| :--- | :--- |
| `socks5` | `listen`, `username`, `password`; defaults to `127.0.0.1:1080` in single-endpoint configs when no other inbound is set |
| `http` | `listen`, `username`, `password`; local HTTP/HTTPS (`CONNECT`) proxy inbound |
| `vless` | `listen`, `uuid`; local VLESS inbound (commonly paired with Clash / OpenClash) |
| `forward` | `listen`, `target`; local TCP port forwarder |
| `clash_provider` | `listen`, `public_host`; serves `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml` |
| `endpoints[]` | Multi-endpoint list; each entry may override `server_addr`, `psk`, `cipher`, `tls`, `kcp`, `stripe_conns`, and inbounds (unspecified fields inherit top-level values) |

### Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (`share_port: true`, `[::]:443`, TLS 1.3, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5/HTTP client
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop + Clash
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS desktop (Demo) + Clash

---

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks & Version History](docs/benchmarks.md)** | Loss sweeps, peak throughput, CPU/RAM & scaling baselines |
| **[Architecture & Build Guide](docs/architecture.md)** | Protocol architecture, implementation details & source builds |
| **[Bandwidth Sizing & Auto-Tuning](docs/bandwidth-tuning.md)** | `bandwidth_mbps` / `max_bandwidth_mbps` tuning, `auto_tune` & `bench-bandwidth.sh` |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo setup & OS RST-suppression rules |

## License

**AGPL-3.0** — see [LICENSE](LICENSE).
