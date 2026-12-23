# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS downloads on `x86_64` Debian 13 (Linux `6.12`, `Intel Core i7-1280P`, `aes-128-gcm`, TLS 1.3 camouflage, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `stripe_conns: auto` unless noted). Controlled `netns` tests use `client ↔ router ↔ server` with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 kB` latency**: median of 5 sequential `64 kB` HTTP responses.
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk download.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 kB` Med | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`85.7 Mbit/s`** | `×1.11` | `142 ms` | `6.5 / 4.5%` | `45.5 / 52.2 MiB` |
| **1%** | **`81.5 Mbit/s`** | `×1.16` | `173 ms` | `7.1 / 4.6%` | `44.9 / 53.3 MiB` |
| **5%** | **`75.3 Mbit/s`** | `×1.28` | `282 ms` | `7.0 / 5.1%` | `46.5 / 58.6 MiB` |
| **10%** | **`69.0 Mbit/s`** | `×1.44` | `158 ms` | `7.3 / 5.9%` | `55.4 / 86.1 MiB` |
| **20%** | **`66.2 Mbit/s`** | `×1.64` | `290 ms` | `7.8 / 6.5%` | `55.8 / 84.9 MiB` |
| **30%** | **`58.1 Mbit/s`** | `×1.96` | `270 ms` | `7.7 / 6.2%` | `56.8 / 89.3 MiB` |
| **40%** | **`53.2 Mbit/s`** | `×2.38` | `308 ms` | `8.5 / 6.5%` | `59.5 / 106.3 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s`)

| Scenario | Config | Throughput | Wire Cost | `64 kB` Med | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`4,388.8 Mbit/s`** | `×1.09` | `19 ms` | `261.2 / 184.5%` | `127.2 / 292.8 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`4,370.9 Mbit/s`** | `×1.09` | `19 ms` | `252.4 / 177.9%` | `127.1 / 303.8 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`1,727.2 Mbit/s`** | `×1.09` | `16 ms` | `78.1 / 45.1%` | `52.4 / 62.5 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`647.5 Mbit/s`** | `×1.10` | `51 ms` | `31.2 / 20.2%` | `67.5 / 77.1 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`1,296.6 Mbit/s`** | `×1.43` | `58 ms` | `102.4 / 71.5%` | `86.5 / 300.4 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`272.7 Mbit/s`** | `×1.12` | `135 ms` | `13.0 / 8.7%` | `63.4 / 78.6 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, 3 pipes engaged)\* | **`777.8 Mbit/s`** | `×1.48` | `135 ms` | `58.5 / 44.2%` | `—` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`680.8 Mbit/s`** | `×1.67` | `133 ms` | `54.9 / 42.9%` | `105.0 / 333.8 MiB` |

*\*15 s run after `auto-stripe` scaled to 3 pipes (`12 s` cold-start on 1 pipe: `364.5 Mbit/s`, `×1.46`, `135 ms`).*

---

## 3. Bandwidth Scaling (`20M–500M`, `120 ms` RTT, `12 s`)

| Rate / Loss | `bw=rate` | Default `bw=250` |
| :---: | :---: | :---: |
| **20M / 0%** | `16.5 Mbit/s` (`×1.12`) | `17.3 Mbit/s` (`×1.10`) |
| **50M / 0%** | `40.9 Mbit/s` (`×1.12`) | `41.2 Mbit/s` (`×1.12`) |
| **100M / 0%** | `82.7 Mbit/s` (`×1.12`) | `82.1 Mbit/s` (`×1.11`) |
| **200M / 0%** | `143.2 Mbit/s` (`×1.11`) | `144.9 Mbit/s` (`×1.11`) |
| **500M / 0%** | `202.8 Mbit/s` (`×1.10`) | `222.4 Mbit/s` (`×1.11`) |
| **20M / 10%** | `14.1 Mbit/s` (`×1.46`) | `12.8 Mbit/s` (`×1.47`) |
| **50M / 10%** | `33.6 Mbit/s` (`×1.45`) | `35.2 Mbit/s` (`×1.41`) |
| **100M / 10%** | `71.8 Mbit/s` (`×1.40`) | `67.0 Mbit/s` (`×1.42`) |
| **200M / 10%** | `133.8 Mbit/s` (`×1.44`) | `123.2 Mbit/s` (`×1.44`) |
| **500M / 10%** | `307.1 Mbit/s` (`×1.52`) | `304.9 Mbit/s` (`×1.47`) |

> Tip: Set `kcp.max_bandwidth_mbps` on both sides to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`1-stream` HTTPS vs Direct TCP+TLS)

### IPv4 Nodes (32 MiB HTTPS)

| Anonymized Node | Direct TCP+TLS (CF / EU) | `kcp-over-tcp` (CF / EU) | Speedup (CF / EU) |
| :--- | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `stripe: 3`) | `1.30 / 0.02 MB/s` | **`28.72 / 7.00 MB/s`** | **`22.1× / 407×`** |
| **HK VPS C** (`200M`, `stripe: 1`) | `1.30 / 0.02 MB/s` | **`17.36 / 5.25 MB/s`** | **`13.4× / 306×`** |
| **HK VPS A** (`1000M`, `stripe: 3`) | `1.30 / 0.02 MB/s` | **`15.65 / 7.43 MB/s`** | **`12.1× / 432×`** |
| **JP VPS B** (`1000M`, 10% loss, `stripe: 3`) | `1.30 / 0.02 MB/s` | **`11.24 / 7.11 MB/s`** | **`8.7× / 414×`** |
| **JP VPS A** (`1000M`, `stripe: 3`) | `1.30 / 0.02 MB/s` | **`9.82 / 3.45 MB/s`** | **`7.6× / 201×`** |
| **HK VPS B** (`250M`, `stripe: 3`) | `1.30 / 0.02 MB/s` | **`8.03 / 3.66 MB/s`** | **`6.2× / 213×`** |
| **US VPS B** (`200M`, `static`, `stripe: 1`) | `1.30 / 0.02 MB/s` | **`6.78 / 6.24 MB/s`** | **`5.2× / 363×`** |

7-endpoint Linux gateway RSS (14 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`100.9 MiB`**.

### Native IPv6 Tunnels (25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + 64-bit Checksum) | **`114.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`112.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`) | **`103.4 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSession` (`aes-128-gcm` in-place) | **`469.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `25.80 ns/op`) | **`3.17 ns/op`** | `0 B/op`, `0 allocs/op` |
