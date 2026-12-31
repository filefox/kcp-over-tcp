# Benchmarks (`v3.0.0` vs `v2.1.2` & Direct TCP+TLS)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers (`x86_64` Debian 13, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled `no_turbo=0`, `CGO_ENABLED=0` static binaries, `cipher: auto` negotiating `aes-128-gcm`, post-quantum hybrid **`X25519MLKEM768`** camouflage, `mtu=1350`, `mode: brutal`, `auto_tune: true`, `auto_fec: true`). Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces (so `AF_PACKET` `PACKET_QDISC_BYPASS` cannot skip shaping).

---

## 1. Controlled 3-Hop `netns`: `v3.0.0` vs `v2.1.2`

| Scenario (`1-stream`, `bw=100`, `CGO_ENABLED=0`) | `v3.0.0` | `v2.1.2` | Delta / Notes |
| :--- | :---: | :---: | :--- |
| **`0 ms`, `0%` unpaced peak** (`64 MiB`, direct veth) | `770.6 Mbit/s` (`48.7 MiB` RSS) | `774.0 Mbit/s` (`43.5 MiB` RSS) | Parity (~0.4%) |
| **`100M / 60 ms`, `0%`** (`TUN` vs `SOCKS5`, `16 MiB`) | `54.1 Mbit/s` (`51.6 MiB` RSS) | `65.1 Mbit/s` (`43.5 MiB` RSS) | Built-in gVisor TUN eliminates separate Clash process |
| **`100M / 120 ms`, `0%` loss** (`16 MiB`) | **`61.5 Mbit/s`** (`61.0 MiB` RSS) | `55.3 Mbit/s` (`53.9 MiB` RSS) | **`+11.2%`** |
| **`100M / 120 ms`, `10%` loss** (`16 MiB`) | **`49.8 Mbit/s`** (`67.1 MiB` RSS) | `39.5 Mbit/s` (`59.9 MiB` RSS) | **`+26.1%`** |
| **`100M / 120 ms`, `20%` loss** (`16 MiB`) | **`47.5 Mbit/s`** (`63.1 MiB` RSS) | `39.4 Mbit/s` (`55.7 MiB` RSS) | **`+20.6%`** |
| **UDP 50 pps jitter** (`120 ms / 10%` loss, 250 pkts) | **`p50=122.0 ms`, `p99=126.9 ms`** (`234/250`) | `p50=163.6 ms`, `p99=506.8 ms` (`250/250`) | **`4.0×` lower P99 tail jitter** (native zero-HoL Datagram vs `CmdUDP`) |
| **Size-split route** (`≤800B 30ms/0%`, `>800B 160ms/12%`, `16 MiB` cold start) | `18.4 Mbit/s` (`46.8 MiB` RSS) | `38.9 Mbit/s` (`53.6 MiB` RSS) | Short cold-start window triggers initial bucket adaptation |

---

## 2. Live WAN (`v3.0.0` Fake-TCP & `udp-h3masq` vs `v2.1.2` vs Direct TCP+TLS)

Both canary nodes run **`v3.0.0` static (`CGO_ENABLED=0`)** on `:443` (`share_port: true` with Caddy) and `:40443` (Fake-TCP + UDP/H3-Masquerade; UDP cleanly skips Caddy's occupied `:443` and binds `:40443`). Existing **`v2.1.2`** gateway clients (`:20814` and `:20818`) interoperate transparently (`HTTP 204`). All benchmarks run single-stream (`1-stream`) from direct WAN (`no_turbo=0`) against `CF 50 MiB` (`52,428,800 B`) and `10× 64 KiB`.

- **Direct TCP+TLS baseline (no proxy)**: `CF 50 MiB` **`3.96 s` (`13.24 MB/s` / `105.9 Mbit/s`)**, `10× 64 KiB` **`p50=832 ms` / `avg=776 ms`**

| Anonymized Node | Transport / Version | `CF 50 MiB` (Time / Speed) | `10× 64 KiB` (`p50 / avg`) | Client CPU (`ticks`) / RSS |
| :--- | :--- | :---: | :---: | :---: |
| **JP VPS C** (`1000M`, congested window) | `v2.1.2` Fake-TCP | `24.77 s` (`2.12 MB/s`) | `811 / 1004 ms` | `79` / `57.2 MiB` |
| **JP VPS C** (`1000M`, congested window) | **`v3.0.0` Fake-TCP** (`pq=true`) | **`22.64 s` (`2.32 MB/s`)** | `893 / 1099 ms` | **`72`** / `51.6 MiB` |
| **JP VPS C** (`1000M`, congested window) | **`v3.0.0` `udp-h3masq`** (Tier-2, `pq=true`) | `22.91 s` (`2.29 MB/s`) | **`627 / 618 ms`** | `85` / **`39.9 MiB`** |
| **HK VPS A** (`1000M`, size-split route\*) | `v2.1.2` Fake-TCP | **`1.66 s` (`31.52 MB/s` / `2.4×` Direct)** | `470 / 475 ms` | `28` / `56.5 MiB` |
| **HK VPS A** (`1000M`, size-split route\*) | **`v3.0.0` Fake-TCP** (`pq=true`) | **`2.66 s` (`19.68 MB/s` / `1.5×` Direct)** | `473 / 473 ms` | `33` / `65.7 MiB` |
| **HK VPS A** (`1000M`, size-split route\*) | **`v3.0.0` `udp-h3masq`** (Tier-2, `pq=true`) | `3.94 s` (`13.32 MB/s` / `1.0×` Direct) | **`435 / 437 ms` (`1.9×` faster)** | `42` / `65.6 MiB` |

*\* `HK VPS A` runs on a size-split route (ICMP/SYN ~28–38 ms CN2 return vs bulk TCP data ~140–184 ms NTT with raw packet loss).*

**Multi-Endpoint Channel-Aware Balancer (`/status.json`, live WAN)**: `routing.balancer: "auto"` scored both nodes lock-free (`JP VPS C`: `transport=udp-h3masq`, `tier=2`, `healthy_slots=4`, `srtt_ms=209`, `loss_pct=3.75%`, `adaptive_mtu=1350`, **`score=243.2`** selected; `HK VPS A`: cold-start `healthy_slots=0`, `score=1000000`; `auth_drops=0`).

---

## 3. Packet-Capture Camouflage Audit (`tshark 4.4.19`)

| Transport / Scope | Fingerprints Audited | Verified Wire Observations (`tshark 4.4.19`) | Malformed |
| :--- | :--- | :--- | :---: |
| **Tier-1 Fake-TCP** (`netns`) | `chrome` (`Chrome 155`), `firefox` (`Firefox 148`), `safari` (`Safari 26.3`) | Valid TLS 1.3 `ClientHello` (`X25519MLKEM768` `0x11ec` + `x25519` `0x001d`, GREASE, `ECH` `0xfe0d`, `ALPS` `0x44cd`, `trust_anchors` `0xca34`, `ALPN=h2,http/1.1`, `SNI=www.microsoft.com`), `ServerHello` `0x11ec`, `rst_count=0` | **`0`** |
| **Tier-2 `udp-h3masq`** (`netns`) | `chrome` (`QUICChrome_146`), `firefox` (`Firefox 148`), `safari` (`Safari 26.3`) | Auto-decrypted RFC 9001 Client Initial (`PING`+`CRYPTO`+`PADDING`, `ALPN=h3`, `X25519MLKEM768`, QTPs `0x3127`/`0x3128="10AF"`/`0x0011` GREASE/`0x0020=65536`/GREASE) & Server Initial (`ACK`+`CRYPTO` `ServerHello 0x11ec`) + 2 Handshake pkts; AES-128-ECB HP 1-RTT Short Header spans all **64/64** byte-0 values (`0x40..0x7F`); unauth probe relayed to `masquerade_addr` (`MASQ:` echo OK) | **`0`** |
| **Tier-3 `xhttp`** (`netns`) | Go TLS 1.3 / `h2` | `139` pkts, `ClientHello` `SNI=www.microsoft.com`, `ALPN=h2,http/1.1`, `X25519MLKEM768` (`4588`) + `secp384r1` (`24`), `ServerHello` `4588` | **`0`** |
| **Live WAN** (`JP VPS C`, `:40443`) | `Fake-TCP` (`24,948` pkts) & `udp-h3masq` (`35,180` pkts) | Real WAN `udp-h3masq` Initials (`4/4`) auto-decrypted as `QUIC v1 0x00000001`, `www.microsoft.com`, `h3`, `4588,29` | **`0`** |

---

## 4. Compatibility, Autonomous E2E & Cross-Platform Build Sizes (`v3.0.0`)

- **Backward Compatibility Gate**: `v3.0.0` server ↔ `v2.1.2` client passed `TCP 4 MiB`, `HTTP`, and `SOCKS5 UDP ASSOCIATE` in `netns`, plus live WAN CT 102 `:20814` & `:20818` (`HTTP 204`).
- **Autonomous Linux E2E (`netns`)**: Real `/dev/net/tun` (`tun_tcp`, `tun_udp`, FakeIP `198.18.0.3`, clean route/device teardown) and real Linux `TProxy` (`tproxy_tcp`, `tproxy_udp`, clean `inet kot_tproxy` & `ip rule` teardown) both passed.
- **Windows 10 VM Validation (`Npcap`)**: `v3.0.0` binary verified `--version`, `mixed`, `--system-proxy` (`ProxyEnable` `0 → 1`), `udp-h3masq` & Fake-TCP `2 MiB` transfers, and `install-windows.ps1` parse check (`0` errors).
- **Binary Sizes (`CGO_ENABLED=0`, stripped `-s -w`)**:

| Target | Build Profile | Size |
| :--- | :--- | :---: |
| `linux/amd64` | Full (incl. gVisor TUN) | `15.6 MiB` (`16.37 MB`) |
| `linux/amd64` | `lite` (`-tags lite`, TProxy only) | `13.3 MiB` (`13.98 MB`) |
| `linux/arm64` | Full / `lite` | `13.7 / 11.4 MiB` |
| `linux/armv7` / `mipsle` | `lite` (`softfloat` on `mipsle`) | `11.8 / 13.5 MiB` |
| `windows/amd64` | Full | `15.8 MiB` (`16.57 MB`) |
| `darwin/amd64` / `arm64` | Full | `15.7 / 13.8 MiB` |
