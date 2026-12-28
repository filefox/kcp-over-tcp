# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` and micro-benchmarks (Sections 1–3, 5) are from **`v2.0.3`**; Live WAN benchmarks (Section 4) are from **`v2.0.4`**. Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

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

> Tip: Set `kcp.max_bandwidth_mbps` (and `max_down_bandwidth_mbps` / `max_up_bandwidth_mbps` on asymmetric home lines) to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v2.0.4`, Afternoon `1-stream` HTTPS vs Direct TCP+TLS)

All 8 VPS nodes run `v2.0.4` on `:443` (`share_port: true` with Caddy, PQ `X25519MLKEM768` + `v2` envelope, `cipher: auto` negotiating `aes-128-gcm`, `StreamFEC` enabled, adaptive dual-stack Happy Eyeballs outbound dialing, bulk-only `fec-memory` + 6-byte `pathRTTOOB` downlink RTT sync, origin-limited `queue-bloat` protection, automatic size-split CN2/NTT route adaptation, and extreme random-loss policer-trap recovery). The 8-endpoint Linux gateway sets top-level `kcp.max_bandwidth_mbps: 1000` and `kcp.max_up_bandwidth_mbps: 60` (matching the local ~50 Mbps asymmetric ISP uplink while preserving full 1000 Mbps downlink).

### Harsh Real-World WAN Scenarios (`v2.0.4`, `1-stream` vs Direct TCP+TLS)

Measured single-thread (`1-stream`) directly against unproxied Direct TCP+TLS over the exact same congested / lossy / asymmetric paths (using server-local loopback to isolate tunnel performance from third-party origin caps, alongside public Cloudflare Anycast `50 MiB` and nearby regional `1 GB` origins):

| Harsh WAN Scenario (Anonymized Node) | Route Condition | Direct TCP+TLS (`1-stream`) | `kcp-over-tcp v2.0.4` (`1-stream`) | Speedup vs Direct |
| :--- | :--- | :---: | :---: | :---: |
| **Size-Split Route — Zero-Memory Cold Start** (`HK VPS A`, `1000M`) | Small-pkt `28 ms` (CN2) / Large-pkt `184 ms` (NTT) + `~4.5%` raw loss | `0.08–0.13 MiB/s` (`0.7–1.1 Mbps`) | **`56.56 MiB/s`** (`474.5 Mbps`, loopback) | **`435×–707×`** |
| **Size-Split Route — Warm Sustained & Public Edge** (`HK VPS A`, `1000M`) | Same (`drain-rtt-rebase` + `sizeSplitFloorMs` + `pathRTTOOB`) | `0.08–0.13 MiB/s` (loopback) / `1.01 MiB/s` (`CF 50M`) | **`75.04–84.95 MiB/s`** (`630–713 Mbps` loopback) / **`28.40–42.40 MiB/s`** (`CF 50M`) | **`577×–653×`** (loopback) / **`28.1×`** (`CF`) |
| **Extreme Random TCP Loss** (`HK VPS B`, `300M`) | `45–50%` rate-independent raw TCP loss (`95%` StreamFEC) | `0.52 MiB/s` (`4.4 Mbps`) | **`9.27 MiB/s`** (`77.8 Mbps`, peak `102 Mbps` loopback) / **`8.88 MiB/s`** (`CF 50M`) | **`17.8×`** |
| **Heavy Packet-Loss Cross-Border Path** (`JP VPS B`, `5000M`) | `140.6 ms` RTT, `60%` ICMP ping loss | `0.32 MiB/s` (`Tokyo 1G`) / `1.01 MiB/s` (`CF 50M`) | **`29.09 MiB/s`** (`Tokyo 1G`) / **`40.96 MiB/s`** (`CF 50M`) | **`90.9×`** (`1G`) / **`40.6×`** (`CF`) |
| **High-Latency Afternoon Congested Exit** (`JP VPS A`, `1000M`) | `481.6 ms` RTT standing ISP queue | `0.32 MiB/s` (`Tokyo 1G`) / `1.01 MiB/s` (`CF 50M`) | **`15.96 MiB/s`** (`Tokyo 1G`) / **`13.52 MiB/s`** (`CF 50M`) | **`49.9×`** (`1G`) / **`13.4×`** (`CF`) |
| **Long-Fat Trans-Pacific Pipe** (`US VPS A`, `1000M`) | `169.4 ms` RTT (`US-West 1G` / `CF 50M`) | `1.08 MiB/s` (`US-West 1G`) | **`24.43–33.44 MiB/s`** (`US-West 1G`) / **`43.29 MiB/s`** (`CF 50M` unthrottled) | **`22.6×–31.0×`** |

### All 8 IPv4 Nodes Panorama (`15:27` Afternoon Snapshot, Live Route Ping + `CF 50 MiB` + Nearby `1 GB` + `10× 64 KiB`)

**Direct TCP+TLS baseline (no proxy, `1-stream`, `15:27` afternoon local time)**:
- `CF 50 MiB` (Anycast): **`1.01 MiB/s`** (`25.00 s` timeout)
- Nearby regional `1 GB (20 s)`: **`1.08 MiB/s`** (US-West) / **`0.32 MiB/s`** (Tokyo)
- `10× 64 KiB` CF (`n=9/10`): **`1,171.1 ms` avg / `944.5 ms` med / `2,641.5 ms` max**

| Anonymized Node | Live Ping (RTT / Loss) | `CF 50 MiB` T1 / T2 (vs Direct `1.01`) | Nearby `1 GB (20 s)` Avg | `64 KiB` Avg / Med / Max (vs Direct `944.5`) | Gateway CPU (Turbo) | Gateway RSS |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **JP VPS B** (`5000M`, `fastcgo`, Tokyo) | `140.6 ms / 60%` | `27.83 /` **`40.96 MiB/s`** (**`40.6×`**) | **`29.09 MiB/s`** (**`90.9×`** vs `0.32`) | `447.4 /` **`352.6`** `/ 916.3 ms` | `13.8%` | `187.2 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`, HKG/TYO) | `28.9 ms / 0%`\* | **`28.40`** `/ 25.69 MiB/s` (**`28.1×`**) | **`15.49 MiB/s`** (**`48.4×`** vs `0.32`) | `473.4 /` **`473.9`** `/ 515.9 ms` | `10.1%` | `196.4 MiB` |
| **US VPS A** (`1000M`, `fastcgo`, US-West) | `169.4 ms / 0%` | *(CF IP rate-limited)*\*\* | **`24.43 MiB/s`** (**`22.6×`** vs `1.08`) | `462.2 /` **`430.2`** `/ 604.8 ms` | `11.4%` | `186.6 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`, Tokyo) | `481.6 ms / 0%` | `9.24 /` **`13.52 MiB/s`** (**`13.4×`**) | **`15.96 MiB/s`** (**`49.9×`** vs `0.32`) | `472.2 /` **`462.5`** `/ 729.0 ms` | `10.3%` | `212.2 MiB` |
| **JP VPS C** (`1000M`, `fastcgo`, Tokyo) | `157.3 ms / 0%` | **`14.52`** `/ 12.75 MiB/s` (**`14.4×`**) | **`12.76 MiB/s`** (**`39.9×`** vs `0.32`) | `619.5 /` **`562.3`** `/ 993.9 ms` | `8.5%` | `206.6 MiB` |
| **HK VPS C** (`200M`, `fastcgo`, HKG/TYO) | `42.4 ms / 0%` | `9.47 /` **`9.77 MiB/s`** (**`9.7×`**) | **`9.84 MiB/s`** (**`30.8×`** vs `0.32`) | `207.9 /` **`167.1`** `/ 351.4 ms` | `9.7%` | `202.2 MiB` |
| **US VPS B** (`200M`, `static`, US-West) | `177.1 ms / 0%` | **`6.55`** `/ 5.94 MiB/s` (**`6.5×`**) | **`5.94 MiB/s`** (**`5.5×`** vs `1.08`) | `415.4 /` **`414.5`** `/ 459.4 ms` | `6.3%` | `212.4 MiB` |
| **HK VPS B** (`300M`, `fastcgo`, HKG/TYO) | `74.3 ms / 0%`\*\*\* | **`4.17`** `/ 3.14 MiB/s` (**`4.1×`**) | **`3.37 MiB/s`** (**`10.5×`** vs `0.32`) | `397.5 /` **`364.1`** `/ 710.7 ms` | `6.5%` | `204.2 MiB` |

*\* `HK VPS A` runs on a size-split route: ICMP/SYN takes a `28.9 ms` CN2 path while bulk TCP data takes a `184 ms` NTT path with `~4.5%` raw loss (its Tokyo `1 GB` column is capped by HK→Tokyo transit, whereas `CF 50 MiB` hits local HKG edge at `28.40 MiB/s` and server loopback reaches `75.0–85.0 MiB/s`).*
*\*\* During this `15:27` snapshot, Cloudflare throttled `US VPS A`'s egress IP on `__down?bytes=52428800` to `~50 KB/s` (`HTTP 200`); `US-West 1 GB` simultaneously sustained **`24.43 MiB/s`** (`380 Mbps` delivered, `4%` FEC), and earlier unthrottled `CF 50 MiB` reached **`43.29 MiB/s`** (`363 Mbps`).*
*\*\*\* `HK VPS B`'s ICMP ping is clean (`74.3 ms / 0%`), while its cross-border TCP path suffered `40–77%` raw random TCP packet loss during this afternoon window.*
*Final 8-endpoint Linux gateway RSS (16 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`214.5 MiB`**. Every node beat Direct TCP+TLS on both throughput (**`4.1×–90.9×`**) and `64 KiB` median latency (`167.1–562.3 ms` vs Direct `944.5 ms`, **`1.7×–5.7×`** faster).*

### Asymmetric Home-Fiber Upload & Concurrent Loaded Latency (`v2.0.4`, `JP VPS B`, ~50M ISP Uplink)

| Metric | Direct TCP+TLS (No Proxy) | `v2.0.4` (`max_up: 60`, Bidirectional Express Lane) |
| :--- | :---: | :---: |
| **`20 MiB` Single-Stream HTTPS Upload** | `5.27 MB/s` (`~42.1 Mbps`) | **`3.95–4.22 MB/s`** (`~31.6–33.8 Mbps`, `80%` of Direct) |
| **Concurrent `generate_204` Latency During Full Upload (`n=10`)** | — | **`524.2 ms` med / `687.8 ms` max** (`min 292.3 ms`) |

### Native IPv6 Tunnels (reference baseline, 25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`v2.0.3`, `1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + AVX2 Checksum) | **`46.24 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`48.86 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`, AVX2) | **`34.93 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`, `v2` envelope + VAES+VPCLMULQDQ) | **`465.4 / 526.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.90 ns/op`) | **`3.108 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`26.67 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`39.24 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Cauchy28` (`Cauchy4_GFNI` / `Cauchy4_AVX2`, 1-to-4 fused Cauchy) | **`1,598 / 2,797 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.63 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`415.0 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`511.5 ns/op`** | `0 B/op`, `0 allocs/op` |
