<div align="center">

# kot

**High-Performance IPv4/IPv6 Autonomous Multi-Transport Proxy (v3.0.0): Fake-TCP + RFC 9000/9001 QUIC v1 UDP/H3-Masquerade + XHTTP, Built-In Mixed/TUN/TProxy/DNS/Routing & Clash Support**

[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MPL-2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#quick-start)
[![Inbound](https://img.shields.io/badge/Inbound-VLESS%20%7C%20HTTP%20%7C%20SOCKS5%20%7C%20Forward-success)](docs/clash-and-firewall.md)

**English** | [简体中文](README.zh-CN.md)

</div>

---

`kot` combines **KCP**, **native zero-HoL UDP datagrams**, and a **3-tier transport fallback stack**: privileged hosts prefer stateful **Fake-TCP**, while restricted hosts without root, drivers, or firewall access automatically skip unsupported dependencies and fall back to **UDP/HTTP3-Masquerade** or **XHTTP** on both server and client.

> [!IMPORTANT]
> **Upgrading to `v3.0.0`**: Fully backward-compatible with **`v2.1.2`** clients/servers over Fake-TCP (`ctrlOpInitV2` capability negotiation). Legacy `v1.x` is not supported.

## Highlights

- **Automatic 3-Tier Fallback (`transport: auto`)**: `Tier-1 Fake-TCP` (`Chrome 155` / `Firefox 148` / `Safari 26.3`, `X25519MLKEM768`) → `Tier-2 UDP/HTTP3-Masquerade` (real RFC 9000/9001 QUIC v1 Initial/Handshake/1-RTT AES-128-ECB HP, `QUICChrome_146` / `Firefox 148` / `Safari 26.3` with `X25519MLKEM768`, auto-skipping busy UDP ports such as Caddy `:443`) → `Tier-3 XHTTP` (HTTP/2+TLS split streams).
- **Standalone Autonomous Client (Optional Clash Replacement)**: Single-port **Mixed** inbound (`SOCKS5` TCP+UDP / `SOCKS4` / `HTTP CONNECT` / `VLESS v0`), OS **system proxy** (`--system-proxy`), cross-platform **TUN** (`gVisor` netstack, excluded in `-tags lite`), Linux **TProxy** (isolated `inet kot_tproxy` table), anti-pollution split **DNS/FakeIP**, TLS/HTTP/QUIC sniffing, `.srs`/text/built-in **rule routing**, and **channel-aware multi-endpoint load balancing** (`SRTT` + loss + effective Mbps).
- **Native Zero-HoL UDP & Full-Cone NAT**: Datagram frames bypass KCP/`smux` head-of-line blocking with micro-window XOR FEC and RFC 4787 Full-Cone NAT for Mixed, TUN, TProxy, SOCKS5, and VLESS UDP.
- **Adaptive Loss Recovery & Port Hopping**: Default **Brutal/BBR `auto_tune`**, dynamic **`auto_fec`**, RTT-aware packet-size drop-window shaping, O(1) large port ranges, and smooth port hopping (zero-drop `HopPort` on UDP / make-before-break on Fake-TCP).
- **Zero-Config Defaults & `:443` Sharing**: Only `psk` and address are needed for PQ TLS 1.3 (`X25519MLKEM768`), `auto-stripe`, roaming, and `SIGHUP` hot-reload; supports `share_port` plus Clash `/clash.yaml`, `/proxies.yaml`, and `/status.json`.

---

## Quick Start

Download prebuilt binaries from **[GitHub Releases](https://github.com/filefox/kot/releases/latest)** (source build guide: [docs/architecture.md](docs/architecture.md#build-from-source)).

> **No need to distinguish root/Admin vs non-root**: Both server and client use the same command, automatically skipping unsupported Fake-TCP, driver, or firewall dependencies (`Tier-1 → Tier-2 → Tier-3`). Pass `--require-faketcp` (or `-RequireFakeTCP` on Windows) only when you explicitly require Fake-TCP and want automatic privilege elevation.

### Option A: `kot://` CLI (4 Lines)

```bash
# Server: generate minimal config and kot:// URI (default auto; supports --listen-ports 40000-45000)
kot init --host node.example.com -o server.yaml
kot server -c server.yaml

# Client: connect directly from the URI (no config file; add --mixed / --tun / --system-proxy / --routing-mode)
kot run "kot://..."
kot run --mixed 127.0.0.1:7890 --system-proxy "kot://..."
```

Send `kill -HUP $(pidof kot)` after editing YAML for zero-downtime hot-reload.

### Option B: One-Click Scripts (Privilege-Agnostic)

**Linux** (supports `server` / `client` / `client --append` / `status` / `uninstall`; non-root defaults to `~/.local/bin` and port `8443`):

```bash
./scripts/deploy.sh server --listen-ports 40443 --no-bench
./scripts/deploy.sh client --server node.example.com --psk "<SERVER_PSK>" --name jp
# Explicitly require Fake-TCP (auto-elevates via sudo if available):
./scripts/deploy.sh server --require-faketcp --port 443 --listen-ports 40443 --no-bench
```

**Windows** (auto-detects Admin vs standard user; skips missing WinDivert/Npcap or firewall in `auto` mode):

```powershell
.\install-windows.ps1 -ServerAddr "jp=node.example.com" -ServerPorts "40443" -PSK "<SERVER_PSK>" -OpenClash
.\install-windows.ps1 -RequireFakeTCP -ServerAddr "jp=node.example.com" -PSK "<SERVER_PSK>"
.\install-windows.ps1 -Status   # or -Uninstall
```

**macOS** (validated on Apple Silicon hardware; non-root installs as a user `LaunchAgent`, root/sudo unlocks `/dev/bpf` Tier-1 Fake-TCP + `pf` RST suppression & `utun` TUN):

```bash
./install-macos.sh --hosts "jp=node.example.com" --server-ports "40443" --psk "<SERVER_PSK>" --open-clash
./install-macos.sh status       # or uninstall
```

Default local Clash & status endpoints: `http://127.0.0.1:18080/clash.yaml`, `/merge.yaml`, `/proxies.yaml`, `/status.json`.

---

## Minimal Config & Common Options

Three lines activate all optimal defaults (`transport: auto`, `tls.enabled: true`, `kcp.mode: brutal`, `auto_tune`, `auto_fec`, `datagram`, `drop_window`, `port_hop`):

```yaml
# Minimal client (defaults to SOCKS5 on 127.0.0.1:1080)
psk: "your-strong-random-psk"
server_addr: "node.example.com:443"
```

```yaml
# Minimal server (serves UDP + XHTTP unprivileged; Fake-TCP + UDP when privileged)
mode: server
psk: "your-strong-random-psk"
listen_addr: "[::]:8443"
```

| Option | Side | Default | Description |
| :--- | :--- | :--- | :--- |
| `psk` | Both | — | Required pre-shared key (must match on both peers) |
| `listen_addr` / `listen_ports` | Server | `[::]:443` / empty | Primary listen address and extra ports/ranges (e.g. `["40000-45000"]`) |
| `server_addr` / `server_ports` | Client | — / empty | Server address and extra ports/ranges (hunting & port hopping) |
| `transport` / `transports` | Cli / Srv | `auto` / `["auto"]` | `auto`, `faketcp`, `udp`, or `xhttp` |
| `share_port` | Server | `true` | Linux Fake-TCP `:443` port sharing (auto-disabled unprivileged) |
| `tls.enabled` / `tls.sni` | Both | `true` / `www.microsoft.com` | PQ TLS 1.3 camouflage toggle and SNI |
| `kcp.mode` / `kcp.bandwidth_mbps` | Both | `brutal` / `0` | Congestion control mode and initial rate (`0` = adaptive startup) |
| `kcp.data_shards` / `parity_shards` | Both | `10` / `3` | Base FEC shards (`0/0` disables; `auto_fec` enabled by default) |
| `stripe_conns` | Client | `auto` | Per-stream striped pipes (`auto`, `1`, or `2–8`) |
| `mixed.listen` / `sysproxy.enabled` | Client | empty / `false` | Unified SOCKS5/SOCKS4/HTTP/VLESS inbound and OS system proxy toggle |
| `tun.enabled` / `tproxy.enabled` | Client | `false` / `false` | Built-in gVisor TUN (full build) or Linux TProxy (recommended on `-tags lite`) |
| `dns.listen` / `routing.balancer` | Client | empty / `auto` | Split DNS/FakeIP server and channel-aware endpoint balancer (`auto`/`fallback`/`round-robin`) |
| `datagram.enabled` / `port_hop.enabled` | Both / Cli | `true` / `true` | Native zero-HoL UDP and smooth port hopping |

Full examples: [Server](configs/server.example.yaml) · [Standalone client (Mixed/TUN/TProxy/DNS/Routing)](configs/client.standalone.example.yaml) · [Single-node client](configs/client.example.yaml) · [Multi-node Clash](configs/client.clash-multi.example.yaml) · [Windows Clash](configs/client.windows-clash.example.yaml) · [macOS Clash](configs/client.macos-clash.example.yaml).

### Recommended Cloudflare Dynamic XHTTP Config (Bypass Lossy/Blocked IPs)

Pair Tier-3 XHTTP with a Cloudflare wildcard Worker (`bash scripts/cf-worker-deploy.sh --token <TOKEN> --domain example.com --random-path --random-header --verify`) and a preferred CF edge domain such as `saas.sin.fan` (community-maintained; inner X25519+PSK AEAD protects all tunnel payloads):

```yaml
transport: auto                   # Tier-1 Fake-TCP -> Tier-2 UDP -> Tier-3 CF XHTTP
xhttp:
  path: "/assets/sync"            # match Worker --allowed-path
  cf_dynamic:
    enabled: true
    domain: "example.com"
    auth_token: "<WORKER_SECRET>"
    auth_header: "X-Client-Signature"
    host_format: "masked"
    preferred_ips: ["saas.sin.fan"]   # or IPs filtered via CloudflareST
    auto_select_ip: true
```

See [Cloudflare Dynamic XHTTP](docs/cloudflare-xhttp.md) for multi-account `domains` (`429` quota failover) and Error 1003 details.

---

## Documentation

- **[Benchmarks](docs/benchmarks.md)** — Loss sweeps, peak throughput, cold/warm lifecycle & live WAN tests
- **[Architecture & Build Guide](docs/architecture.md)** — Multi-transport design, protocol specs & zero-CGO builds
- **[Bandwidth Sizing & Auto-Tuning](docs/bandwidth-tuning.md)** — `bandwidth_mbps` / `max_bandwidth_mbps` & sizing script
- **[Clash Integration & Firewall](docs/clash-and-firewall.md)** — `/status.json`, OpenClash setup & WinDivert/RST rules
- **[Cloudflare Dynamic XHTTP](docs/cloudflare-xhttp.md)** — Wildcard Worker auto-deploy script, HMAC auth, `packet-up`, preferred IPs & multi-domain failover

## Protocol References & License

Independent clean-room implementation (original `kot-*` wire format), conceptually informed by [KCP](https://github.com/xtaci/kcp-go), [smux](https://github.com/xtaci/smux), [Hysteria Brutal](https://v2.hysteria.network/), RFC 9000 (QUIC), FIPS 203 (ML-KEM-768), RFC 8305 (Happy Eyeballs), RFC 4787 (Full-Cone NAT), Tetrys (RFC 9407), BBRv2/v3, and uTLS (full list: [Architecture](docs/architecture.md#referenced-open-source-protocols--research)).

**License**: **MPL-2.0** — see [LICENSE](LICENSE).
