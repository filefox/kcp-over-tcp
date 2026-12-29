# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers (`x86_64` Debian 13, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, elastic subflow striping `elastic_stripe`, and per-client NAT `ClientInstanceID` isolation, `stripe_conns: auto` unless noted). Live WAN benchmarks (Section 4) and zero-allocation micro-benchmarks (Section 5) are updated for **`v2.1.0`**. Controlled `netns` tests (Sections 1–3) use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk transfer.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`83.2 Mbit/s`** | `×1.17` | `169.4 / 147.8 / 259.6 ms` | `7.7 / 4.6%` | `40.6 / 44.1 MiB` |
| **1%** | **`76.4 Mbit/s`** | `×1.27` | `140.8 / 140.9 / 148.4 ms` | `7.3 / 5.1%` | `41.3 / 41.3 MiB` |
| **5%** | **`72.0 Mbit/s`** | `×1.34` | `165.7 / 141.0 / 393.0 ms` | `7.2 / 5.2%` | `40.5 / 44.5 MiB` |
| **10%** | **`67.2 Mbit/s`** | `×1.44` | `145.3 / 145.1 / 152.8 ms` | `7.2 / 4.6%` | `41.8 / 42.5 MiB` |
| **20%** | **`59.5 Mbit/s`** | `×1.62` | `151.3 / 149.2 / 169.2 ms` | `6.7 / 5.1%` | `40.4 / 47.0 MiB` |
| **30%** | **`47.6 Mbit/s`** | `×1.99` | `152.0 / 151.0 / 181.2 ms` | `6.4 / 4.3%` | `39.3 / 45.6 MiB` |
| **40%** | **`42.7 Mbit/s`** | `×2.23` | `204.4 / 156.9 / 425.0 ms` | `6.2 / 4.6%` | `42.1 / 48.1 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s` / `15 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,763.6 Mbit/s`** | `×1.88` | `18.7 / 12.5 ms` | `328.5 / 210.7%` | `143.9 / 188.4 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,740.1 Mbit/s`** | `×1.94` | `19.1 / 12.8 ms` | `330.4 / 212.4%` | `147.5 / 191.7 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`2,055.0 Mbit/s`** | `×1.15` | `9.9 / 9.2 ms` | `98.7 / 62.6%` | `62.2 / 65.0 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`1,610.0 Mbit/s`** | `×1.17` | `50.2 / 49.6 ms` | `89.4 / 52.7%` | `82.4 / 85.6 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`1,552.3 Mbit/s`** | `×1.43` | `52.2 / 50.0 ms` | `104.9 / 58.4%` | `80.4 / 74.9 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`553.2 Mbit/s`** | `×1.46` | `129.8 / 129.2 ms` | `32.7 / 21.0%` | `92.0 / 76.1 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`603.2 Mbit/s`** | `×1.53` | `131.8 / 132.3 ms` | `38.6 / 24.5%` | `102.9 / 88.9 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`562.0 Mbit/s`** | `×1.80` | `157.3 / 130.4 ms` | `40.1 / 24.6%` | `97.9 / 89.4 MiB` |
| **`200 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`, `15 s`) | **`382.1 Mbit/s`** | `×1.17` | `211.2 / 210.8 ms` | `19.9 / 13.4%` | `89.6 / 90.9 MiB` |
| **`200 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`293.7 Mbit/s`** | `×1.79` | `214.9 / 212.9 ms` | `20.2 / 13.1%` | `86.7 / 94.4 MiB` |
| **`200 ms`, `20%`** | `auto` (`bw=500`, `15 s`) | **`280.4 Mbit/s`** | `×1.92` | `213.6 / 213.6 ms` | `20.3 / 12.8%` | `89.6 / 92.2 MiB` |

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` (`max_bandwidth_mbps=rate`) | Default `bw=250` (unset ceiling) |
| :---: | :---: | :---: |
| **20M / 0%** | **`16.6 Mbit/s`** (`×1.18`) | `11.5 Mbit/s` (`×1.53`) |
| **50M / 0%** | **`41.6 Mbit/s`** (`×1.18`) | `35.8 Mbit/s` (`×1.40`) |
| **100M / 0%** | **`81.9 Mbit/s`** (`×1.17`) | `64.8 Mbit/s` (`×1.28`) |
| **200M / 0%** | **`161.6 Mbit/s`** (`×1.17`) | `151.2 Mbit/s` (`×1.19`) |
| **500M / 0%** | **`384.4 Mbit/s`** (`×1.18`) | `254.6 Mbit/s` (`×1.56`) |
| **20M / 10%** | **`13.7 Mbit/s`** (`×1.44`) | `12.2 Mbit/s` (`×2.76`) |
| **50M / 10%** | **`34.0 Mbit/s`** (`×1.44`) | `32.6 Mbit/s` (`×1.72`) |
| **100M / 10%** | **`67.0 Mbit/s`** (`×1.44`) | `69.4 Mbit/s` (`×1.67`) |
| **200M / 10%** | **`131.2 Mbit/s`** (`×1.44`) | `123.6 Mbit/s` (`×1.45`) |
| **500M / 10%** | **`320.6 Mbit/s`** (`×1.44`) | `274.0 Mbit/s` (`×1.62`) |

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `200 Mbit/s` Cap, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | **`169.8 Mbit/s`** (`20.24 MiB/s`) | `×1.15` | `146.7 / 130.2 ms` | `11.0 / 7.1%` | `48.1 / 50.4 MiB` |
| **0%** | Warm | **`174.8 Mbit/s`** (`20.84 MiB/s`) | `×1.14` | `159.0 / 144.9 ms` | `12.2 / 8.5%` | `58.3 / 63.7 MiB` |
| **0%** | Wait `30 s` | **`173.3 Mbit/s`** (`20.66 MiB/s`) | `×1.15` | `129.7 / 129.5 ms` | `11.0 / 7.2%` | `64.4 / 67.2 MiB` |
| **10%** | Cold | **`135.7 Mbit/s`** (`16.17 MiB/s`) | `×1.43` | `137.0 / 137.0 ms` | `10.7 / 7.0%` | `49.6 / 50.8 MiB` |
| **10%** | Warm | **`138.9 Mbit/s`** (`16.55 MiB/s`) | `×1.44` | `152.5 / 153.1 ms` | `11.9 / 8.0%` | `52.1 / 58.8 MiB` |
| **10%** | Wait `30 s` | **`139.3 Mbit/s`** (`16.60 MiB/s`) | `×1.43` | `153.0 / 153.1 ms` | `12.1 / 8.5%` | `61.6 / 62.9 MiB` |

### Multipath Skewed-Port Hunting & Abrupt-Cancel Wire Efficiency (`v2.0.5`, `netns`)

| Controlled Scenario (`1-stream`) | Configuration | Sustained Throughput | Wire Cost / Leak | `64 KiB` Median |
| :--- | :--- | :---: | :---: | :---: |
| **Symmetric `100M`, `120 ms`, `0%` loss** | `stripe_conns: auto` | **`86.0 Mbit/s`** | `×1.15` | `148.3 ms` |
| **Symmetric `100M`, `120 ms`, `10%` loss** | `stripe_conns: auto` | **`67.9 Mbit/s`** (T1) / `61.3 Mbit/s` (T2) | `×1.63` | **`133.1 ms`** |
| **Skewed Multi-Port** (`:443` `320 ms/12%/20M` vs `:40443` `100 ms/2%/100M`) | `stripe_conns: 4`, `server_ports: ["40443"]` | **`76.8 Mbit/s`** (auto-converged onto `:40443`) | **`×1.29`** | **`120.6 ms`** |
| **Abrupt Download Cancel** (`100M`, `120 ms`, `0%`, `curl --max-time 3`) | `stripe_conns: 4` (post-abort `3 s` server `tx_bytes`) | `25.63 MiB` delivered in `3 s` | **`0.76 MiB` post-abort** (~1 RTT in-flight) | — |

> Tip: Set `kcp.max_bandwidth_mbps` (and `max_down_bandwidth_mbps` / `max_up_bandwidth_mbps` on asymmetric home lines) to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v2.1.0`, `1-stream` HTTPS vs Direct TCP+TLS)

All 8 VPS nodes and the 8-endpoint Linux gateway run **`v2.1.0`** on `:443` (`share_port: true` with Caddy) and `:40443` (`listen_ports: [443, 40443]`, PQ `X25519MLKEM768` + `v2` envelope, `cipher: auto` negotiating `aes-128-gcm`, `StreamFEC` enabled, elastic subflow striping `elastic_stripe`, per-client NAT `ClientInstanceID` isolation, 0-RTT `ctrlOpInitV2` pipeline ordering, ECF/BLEST path-aware multipath scheduling, and live `/status.json` telemetry). The gateway sets top-level `server_ports: ["40443"]`, `kcp.max_bandwidth_mbps: 1000`, and `kcp.max_up_bandwidth_mbps: 60` (matching the local ~50 Mbps asymmetric ISP uplink while preserving full 1000 Mbps downlink).

### All 8 IPv4 Nodes Panorama (`v2.1.0`, Live Route Ping + `CF 50 MiB` + `10× 64 KiB` + Server/Gateway CPU & RSS vs Direct TCP+TLS)

**Direct TCP+TLS baseline (no proxy, `1-stream`, PVE direct WAN)**:
- `CF 50 MiB` (Anycast): **`8.21 MiB/s`**
- `10× 64 KiB` CF (`n=10/10`): **`945.5 ms` avg / `826.2 ms` med / `2,142.8 ms` max**
- `20 MiB` HTTPS upload: **`5.80 MB/s`**

| Anonymized Node | Live Ping (RTT / Loss) | `CF 50 MiB` T1 / T2 (vs Direct `8.21`) | `64 KiB` Avg / Med / Max (vs Direct `826.2`) | CPU (`srv / gw`) | RSS (`srv / gw`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **JP VPS B** (`5000M`, `fastcgo`) | `142.5 ms / 0%` | `39.34 /` **`41.42 MiB/s`** (**`5.0×`**) | `334.6 /` **`320.5`** `/ 468.2 ms` (**`2.6×`** faster) | `43.7 / 17.7%` | `71.7 / 102.7 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`) | `106.6 ms / 10%` | `23.53 /` **`33.72 MiB/s`** (**`4.1×`**) | `228.3 /` **`218.8`** `/ 333.9 ms` (**`3.8×`** faster) | `17.9 / 14.1%` | `68.2 / 96.8 MiB` |
| **JP VPS C** (`1000M`, `fastcgo`) | `110.2 ms / 0%` | `19.44 /` **`29.69 MiB/s`** (**`3.6×`**) | `245.8 /` **`244.9`** `/ 303.5 ms` (**`3.4×`** faster) | `16.9 / 10.8%` | `62.3 / 155.9 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`) | `26.9 ms / 0%`\* | `21.21 /` **`22.58 MiB/s`** (**`2.8×`**) | `465.6 /` **`448.6`** `/ 580.3 ms` (**`1.8×`** faster) | `31.0 / 12.4%` | `66.0 / 119.2 MiB` |
| **HK VPS C** (`200M`, `fastcgo`) | `37.3 ms / 0%` | `13.87 /` **`17.06 MiB/s`** (**`2.1×`**, ~full 200M) | `153.9 /` **`138.9`** `/ 255.7 ms` (**`5.9×`** faster) | `38.8 / 8.5%` | `40.8 / 113.3 MiB` |
| **US VPS A** (`1000M`, `fastcgo`) | `167.8 ms / 0%` | `0.05 /` **`10.96 MiB/s`** (**`1.3×`**)\*\* | `425.4 /` **`417.4`** `/ 464.7 ms` (**`2.0×`** faster) | `11.6 / 1.7%` | `127.8 / 128.2 MiB` |
| **HK VPS B** (`300M`, `fastcgo`) | `32.4 ms / 0%` | `3.64 /` **`4.09 MiB/s`** | `506.3 /` **`486.2`** `/ 698.2 ms` (**`1.7×`** faster) | `15.5 / 4.9%` | `45.8 / 124.4 MiB` |
| **US VPS B** (`200M`, `static`) | `170.8 ms / 10%`\*\* | `0.01 /` **`3.90 MiB/s`** | `424.2 /` **`427.0`** `/ 463.6 ms` (**`1.9×`** faster) | `7.2 / 2.2%` | `48.2 / 147.4 MiB` |

*\* `HK VPS A` runs on a size-split route: ICMP/SYN takes a `26.9 ms` CN2 path while bulk TCP data takes a `~140–184 ms` NTT path with raw packet loss.*
*\*\* `US VPS A` and `US VPS B` hit transient cold-start/cross-border dips on run 1 and recovered to `10.96 MiB/s` and `3.90 MiB/s` on run 2. Peak gateway RSS after the full 8-node sweep was **`155.9 MiB`**, VPS server RSS ranged **`40.8–127.8 MiB`** (CPU `7.2%–43.7%`), and **all 8/8 nodes** beat Direct TCP+TLS on `64 KiB` median latency (`138.9–486.2 ms` vs Direct `826.2 ms`, **`1.7×–5.9×`** faster).*

### Asymmetric Home-Fiber Upload (`v2.1.0`, `JP VPS B`, ~50M ISP Uplink)

| Metric | Direct TCP+TLS (No Proxy) | `v2.1.0` (`max_up: 60`) |
| :--- | :---: | :---: |
| **`20 MiB` Single-Stream HTTPS Upload** | `5.80 MB/s` | **`1.71 MB/s`** (transient uplink congestion during snapshot) |

### Native IPv6 Tunnels (reference baseline, 25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`v2.1.0`, `1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + AVX2 Checksum) | **`44.85 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`45.33 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`, AVX2) | **`29.56 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`, `v2` envelope + VAES+VPCLMULQDQ) | **`457.2 / 502.2 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.90 ns/op`) | **`3.108 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`27.92 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`38.77 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Cauchy28` (`Cauchy4_GFNI` / `Cauchy4_AVX2`, 1-to-4 fused Cauchy) | **`1,561 / 2,765 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`23.16 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`414.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`513.5 ns/op`** | `0 B/op`, `0 allocs/op` |
