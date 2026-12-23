<div align="center">

# kcp-over-tcp

**High-Performance IPv4/IPv6 KCP-over-FakeTCP Proxy with Xray REALITY-Style TLS 1.3 Camouflage, Adaptive FEC, Zero-Alloc Pipeline & Cross-Platform Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPLv3-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS%20(Demo)-lightgrey)](#quick-start-one-click-deployment)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kcp-over-tcp` tunnels **KCP** (fast ARQ + adaptive Reed-Solomon FEC) inside a **stateful Fake-TCP** transport over **IPv4 or IPv6** with **Xray REALITY-style TLS 1.3 camouflage**, delivering high single-thread throughput and low latency over high-loss WAN links and UDP-throttled networks without TCP-over-TCP meltdown or kernel `RST` storms.

## Key Features

- **Dual-Stack IPv4 & IPv6 Fake-TCP Transport**: Full 3-way TCP handshake (`SYN`/`SYN-ACK`/`ACK`), RFC 1982 wrap-around `seq`/`ack`, dynamic `PSH` flags & receive window, randomized IPv4 ID / stable IPv6 Flow Label, jittered NAT keepalive, and graceful `FIN|ACK` teardown. Supports native IPv6 tunnels (`listen_addr: "[::]:443"`, `server_addr: "[2001:db8::10]:443"`), automatic IPv6 route & NDP gateway MAC discovery (Linux Netlink `RTM_GETNEIGH`, Windows `netsh`, macOS `ndp`), IPv6 cBPF/libpcap filtering, and `ip6tables` / `nftables` / `pf inet6` / `netsh` RST suppression — plus mixed IPv4 & IPv6 endpoints in a single client process.
- **Kernel-Native Port Sharing (`share_port: true`, default on Linux `:443`)**: Coexists natively with existing TCP services on the same port (e.g., Caddy / Nginx / Xray on `:443`) using a pure-Go zero-CGO Linux `NFQUEUE` (`fail-open bypass`) + `conntrack mark` pipeline. Unauthenticated traffic passes natively through the kernel to the existing service, while authenticated `kcp-over-tcp` handshakes are hijacked seamlessly via egress `SYN-ACK` learning (with `CHECKSUM_PARTIAL` TX offload compatibility). Set `share_port: false` (or `--no-share-port`) for legacy standalone raw-table RST suppression.
- **Xray REALITY-Style TLS 1.3 Camouflage & Active-Probe Fallback**: Chrome 155 `ClientHello` fingerprint (aligned with `refraction-networking/utls` `HelloChrome_155` / Xray `hellochrome_155`, JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`: `X25519MLKEM768`, `ML-DSA-44/65/87`, new ALPS `0x44cd`, `trust_anchors`, `GREASE ECH`, multi-segment OOO reassembly, 1-RTT X25519 + PSK auth), realistic 3-segment ~3–4 KB `ServerHello` flight, virtual multi-segment `17 03 03` TLS record framing, 8128-packet anti-replay window, and transparent active-probe fallback (`tls.fallback_addr`, returning real X.509 cert chains & HTTP/2 responses to scanners with 0% hot-path overhead).
- **Wire-Rate Brutal Pacing, Dynamic Auto-FEC, Type-II RS-HARQ & Loss-Adaptive Striping**: Shared host-level Brutal Ethernet wire-rate pacer (accounting for L2/L3/L4/TLS framing + FEC + retransmits) with zero-delay ACK bypass, queue-bloat/RTO-aware congestion backoff, clean-route micro-burst pacing (`16–24 KiB` at `<3%` loss) & `probe-accept` headroom cap, encrypted bandwidth auto-negotiation (hard-capped by `max_bandwidth_mbps` as `min(server, client)`), **Zero-Compute Adaptive FEC (`kcp.auto_fec`, default on — skips Reed-Solomon encoding at 0% and suppresses false escalation on queueing RTOs)**, **Type-II RS-HARQ incremental parity repair (`capHARQ = 0x20`, backward compatible — out-of-band NACK triggers deduplicated high-index parity resends before ARQ fallback)**, **automatic loss-adaptive `stripe_conns` (default `auto`: keeps `1` pipe for `<2 Mbps` interactive traffic and scales `1..8` pipes under bulk load by live pre-FEC packet loss, capacity, and RTT with step-down hysteresis & lazy slot dialing)**, and **RTT/loss-gated MPTCP-style head-of-line reinjection (`ctrlOpCaps`)**.
- **Low-CPU, Low-RAM Zero-Allocation Pipeline (`0 B/op, 0 allocs/op`)**: Patched `O(1)` `parse_ack` / `O(K+N)` batched `parse_fastack` + `IKCP_FLUSH_NEW` fast send path + zero-map fixed-ring `fecDecoder`; Linux `SYS_SENDMMSG` batch TX + `PACKET_QDISC_BYPASS`; 64-bit hardware-carry IPv4/IPv6/TCP checksums; `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305` with batched sealing, in-place AEAD decryption, and lock-free RX hot path; per-interface shared `RawLink` + `ClientMux` across multi-endpoint gateways with adaptive `GOMEMLIMIT`; assembly `fastcgo`, pure-Go Linux `TPACKET_V3` static binary, zero-CGO Windows Npcap binary, and pure-Go macOS `/dev/bpf` + `pf` **Demo** client.
- **Native VLESS / HTTP / SOCKS5 / Clash Integration**: Single-process multi-endpoint gateway supporting per-node VLESS, local HTTP/HTTPS (`CONNECT`), SOCKS5, and TCP forward inbounds (all supporting IPv4 & IPv6 targets), plus `/clash.yaml`, `/merge.yaml`, and `/proxies.yaml` with automatic `IP-CIDR` / `IP-CIDR6` loop-prevention rules for OpenClash, Clash Verge Rev, and Mihomo Party.

---

## Quick Start (One-Click Deployment)

> **Download Prebuilt Releases**: Download the release archive for your platform from **GitHub Releases** (no Go toolchain required — archives include prebuilt binaries, `scripts/deploy.sh`, and `scripts/bench-bandwidth.sh`. For source builds, see [docs/architecture.md](docs/architecture.md#build-from-source)).

### 1. Deploy Server (Linux)

> **Tip**: `deploy.sh` auto-detects bundled binaries inside the extracted release directory and integrates the lightweight bandwidth sizing test (`~3 MiB` on `<=60M` small VPSes, `~43 MiB` on `>60M`). Interactive installs prompt `[y/N]` when `--bandwidth` is omitted (Enter skips with 0 test traffic and uses the safe `250 Mbps` default), or pass `--auto-bandwidth` to auto-tune immediately.

```bash
# 1) Download latest release archive (x86_64; for ARM64 use kcp-over-tcp-linux-arm64.tar.gz)
curl -fLO https://github.com/filefox/kcp-over-tcp/releases/latest/download/kcp-over-tcp-linux-amd64.tar.gz
tar -xzf kcp-over-tcp-linux-amd64.tar.gz && cd kcp-over-tcp-linux-amd64

# 2) Deploy server (defaults to :443 with share_port: true, coexisting natively with Caddy/Nginx/Xray; FEC is automatic)
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com

# Optional: auto-measure steady-state upload & configure optimal bandwidth_mbps / burst
sudo ./scripts/deploy.sh server --port 443 --sni www.microsoft.com --auto-bandwidth

# Optional: dedicated port without port sharing (legacy raw-table RST suppression)
sudo ./scripts/deploy.sh server --no-share-port --port 40443 --sni www.microsoft.com

# Optional: zero-dependency static binary (older glibc < 2.32 / Alpine / low RAM; auto-selects kcp-over-tcp-static)
sudo ./scripts/deploy.sh server --no-cgo --port 443 --sni www.microsoft.com
```

> **Dual-Stack IPv4 + IPv6, Default `share_port: true` (`:443`) & Built-In Auto-Firewall**: Since `v1.6.0`, servers default to `listen_addr: "[::]:443"` with **`share_port: true`** (`NFQUEUE --queue-bypass`, `queue=4430`), allowing `kcp-over-tcp` to share `:443` natively with existing Caddy/Nginx/Xray services for stronger stealth and eliminating extra exposed ports. Unauthenticated traffic (including browsers, scanners, and HTTPS/WebSocket/VMess services behind Caddy) stays on the kernel TCP stack untouched; pass `share_port: false` (or `--no-share-port`) to opt into legacy standalone raw-table RST suppression. Built-in auto-firewall remains enabled by default (`--auto-firewall=true --firewall-backend=auto`, preferring `nftables` with automatic fallback to `iptables` + `ip6tables`).

> **Tip — Always Configure `kcp.max_bandwidth_mbps`**: Set `kcp.max_bandwidth_mbps` on **both** server and client to your actual port ceiling (e.g., `200`, `300`, `1000`, `2500`; negotiated as `min(server, client)`). When omitted, `auto_tune` defaults to `min(2500, max(1000, 2 × bandwidth_mbps))`, which can overshoot hard-capped or shallow-queue ports. In `v1.5.5` A/B testing on a 1 Gbps high-RTT (~166 ms) optimized route, combining `max_bandwidth_mbps`, the `probe-accept` headroom cap, and clean-route burst pacing improved `1-stream` from `157.7` → **`413.2 Mbps`**, `4-stream` from `421.7` → **`499.4 Mbps`**, and cut retransmits from `7.68%` → **`2.42%`**; on a heavy-loss route (`13%–29%` loss), sustained `1-stream` held **`170.4 Mbps`**.
>
> **Recent `v1.6.0` Optimization & Stealth Results**:
> - **Default `share_port: true` on `:443`**: Verified live across 7 production nodes (both `fastcgo`+`libpcap` and `CGO_ENABLED=0` static `AF_PACKET`+`glibc 2.31`, NAT private NIC and `nftables`-only hosts) coexisting with live Caddy on `*:443` — **7/7** passed Caddy HTTPS (`200`), `NFQUEUE drop=0`, `generate_204`, and `30 MB` single-stream downloads (`31.5–99.7 Mbps`).
> - **Stability Fixes (`auto-stripe` & `KFIN`)**: Added cold-start/burst `auto-stripe` guards (`rxLossSeeded` + `bulkRateStreak`) to avoid unnecessary multi-pipe fan-out on short requests, and an AEAD-authenticated graceful-close notice (`KFIN`) for immediate server-side session teardown (unauthenticated `FIN`/`RST` remain ignored).
>
> **Previous `v1.5.6` Optimization Results**: With **Type-II RS-HARQ** incremental parity repair and interactive `<2 Mbps` `auto-stripe = 1`, deterministic tail-drop simulation (`120ms RTT`) improved `p95` `485ms → 262ms` (`-46%`) and `max` `485ms → 265ms` while cutting deduplicated repair packets by `57%`. In live heavy-loss testing (`~129ms RTT`, `12%–36%` loss, vs `v1.5.5`), `1-RTT p95` dropped `222ms → 140ms` (`-37%`), `TTFB p95` dropped `498ms → 283ms` (`-43%`), and a `1 GiB` single-stream download improved from `176.79s` (`48.6 Mbps`) to **`152.10s` (`56.5 Mbps`, `+16.3%`)** with `TTFB` `262ms → 131ms` (`-50%`).

### 2. Deploy Client / OpenClash Gateway (Linux)

After extracting the matching Linux release archive on your client or soft-router host:

```bash
# Built-in defaults: --bandwidth 250 (wire-rate budget), automatic stripe_conns (1..3 by loss/capacity), and dynamic multi-tier FEC with per-node memory
# Supports IPv4 (203.0.113.10:40443) or bracketed IPv6 ([2001:db8::10]:40443)
sudo ./scripts/deploy.sh client \
  --server 203.0.113.10:40443 \
  --psk "<PSK_FROM_SERVER>" \
  --sni www.microsoft.com \
  --name jp \
  --vless-port 10811 \
  --clash-port 18080

# Incrementally add another server later (keeps existing nodes, auto-assigns next free VLESS port, supports different PSK/SNI & mixed IPv4/IPv6)
sudo ./scripts/deploy.sh client --append \
  --server '[2001:db8::20]:40443' \
  --psk "<SECOND_SERVER_PSK>" \
  --name hk

# Standalone bandwidth test / status / clean uninstall
./scripts/deploy.sh bench server
sudo ./scripts/deploy.sh status
sudo ./scripts/deploy.sh uninstall
```

> **Tip (Multi-Server / Incremental Deployment & Local-Only Proxy)**: To connect to multiple servers from a single Linux client process, do **not** run multiple instances — simply run `deploy.sh client --append ...` for each additional server (interactive runs also prompt to append when `/etc/kcp-over-tcp/client.yaml` already exists). The script automatically avoids port/name collisions, supports per-endpoint overrides for `psk` / `tls.sni` / `cipher` / `kcp` (inheriting the top-level PSK when `--psk` is omitted), validates the config before touching the live file, and restarts the service so `--auto-firewall` and the Clash subscription URLs update automatically (manual multi-endpoint example: [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml)). If you only need a local single-server SOCKS5/HTTP proxy without Clash, pass `--socks5-port 1080 --http-port 10821 --vless-port "" --clash-port ""`.

### 3. Deploy Client on Windows (No Linux / No Soft Router) + Clash

Download and extract `kcp-over-tcp-windows-amd64.zip` from **GitHub Releases**, double-click **`一键安装.bat`** (interactive wizard), or run PowerShell inside the extracted directory (auto-elevates via UAC while preserving parameters; supports `-Hosts` alias):

```powershell
# Interactive wizard (checks/installs Npcap, registers background task, launches Clash import; prompts to append if config exists)
.\install-windows.ps1

# Non-interactive multi-node install + one-click Clash Verge Rev / Mihomo Party import
.\install-windows.ps1 -ServerAddr "jp=203.0.113.10:40443,hk=203.0.113.20:40443" -PSK "<PSK_FROM_SERVER>" -SNI "www.microsoft.com" -OpenClash

# Incrementally append new server(s) later (keeps existing nodes, auto-assigns free VLESS/HTTP ports, supports different PSK/SNI & IPv6)
.\install-windows.ps1 -Append -ServerAddr "sg=[2001:db8::30]:40443" -PSK "<SECOND_PSK>" -SNI "www.bing.com"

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

## Documentation

| Document | Contents |
| :--- | :--- |
| **[Benchmarks & Version History](docs/benchmarks.md)** | `0%–40%` loss sweep, unlimited peak bandwidth, CPU/RAM & `20M–500M` scaling baselines across `kcp-over-tcp` revisions — plus `v1.3` single-core, live WAN (IPv4/IPv6) & zero-alloc micro-benchmarks |
| **[Architecture & Build Guide](docs/architecture.md)** | System architecture diagram, Fake-TCP / REALITY TLS 1.3 / Brutal / Adaptive FEC protocol deep-dive, and source compilation instructions |
| **[Bandwidth Sizing & Tuning](docs/bandwidth-tuning.md)** | `kcp.bandwidth_mbps` sizing formula, `scripts/bench-bandwidth.sh` (`server` / `probe` / `sweep`), and 20M–50M metered/lossy VPS tuning |
| **[Clash Integration & Firewall](docs/clash-and-firewall.md)** | OpenClash / Mihomo `proxy-providers` & `dialer-proxy` setup, Windows Clash URLs, and Linux/Windows `RST` suppression firewall rules |

## Configuration Examples

- [configs/server.example.yaml](configs/server.example.yaml) — Linux server (IPv4/IPv6 `listen_addr`, TLS 1.3 SNI allowlist, REALITY fallback, Brutal & `auto_fec`)
- [configs/client.example.yaml](configs/client.example.yaml) — Single-endpoint SOCKS5/HTTP client (IPv4 or `[IPv6]:port` `server_addr`)
- [configs/client.clash-multi.example.yaml](configs/client.clash-multi.example.yaml) — Multi-endpoint VLESS gateway + OpenClash `proxy-providers`
- [configs/client.windows-clash.example.yaml](configs/client.windows-clash.example.yaml) — Windows desktop multi-endpoint VLESS + Clash Verge Rev / Mihomo Party
- [configs/client.macos-clash.example.yaml](configs/client.macos-clash.example.yaml) — macOS desktop (**Demo**, untested on real Mac) multi-endpoint VLESS + Clash Verge Rev / Mihomo Party

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE).
