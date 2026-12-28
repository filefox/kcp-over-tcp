# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers on **`v2.0.3`** (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled for controlled `netns` and micro-benchmarks, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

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

## 4. Live WAN (`v2.0.3`, Midday `1-stream` HTTPS vs Direct TCP+TLS, Nearby Regional Origins)

All 8 VPS nodes run `v2.0.3` on `:443` (`share_port: true` with Caddy, PQ `X25519MLKEM768` + `v2` envelope, `cipher: auto` negotiating `aes-128-gcm`, `StreamFEC` enabled, adaptive dual-stack Happy Eyeballs outbound dialing, bulk-only `fec-memory` sampling, and origin-limited `queue-bloat` protection). The 8-endpoint Linux gateway sets top-level `kcp.max_bandwidth_mbps: 1000` and `kcp.max_up_bandwidth_mbps: 60` (matching the local ~50 Mbps asymmetric ISP uplink while preserving full 1000 Mbps downlink). Each node is tested against nearby regional origins (Cloudflare Anycast `50 MiB` first, then regional `1 GB` Vultr Tokyo / US-West without Europe detours, followed by `10× 64 KiB` CF).

**Direct TCP+TLS baseline (no proxy, `1-stream`, 12:44 local midday)**:
- `CF 50 MiB` (Anycast): **`9.99 MiB/s`** (`5.00 s`)
- Nearby regional `1 GB (20 s)`: **`18.01 MiB/s`** (US-West) / **`0.25 MiB/s`** (Tokyo)
- `10× 64 KiB` CF (`n=10`): **`995.7 ms` avg / `990.1 ms` med / `1,503.0 ms` max**

### IPv4 Nodes (`CF 50 MiB`, Nearby `1 GB`, `10× 64 KiB`, Gateway CPU & RSS)

| Anonymized Node | Nearby `1 GB (15–20 s)` Avg | `CF 50 MiB` T1 / T2 (vs Direct `9.99`) | `64 KiB` Avg / Med / Max (vs Direct `990.1`) | Gateway CPU (`1.8 GHz`) | Gateway RSS |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `fastcgo`, US-West) | **`43.53 MiB/s`** (**`2.4×`** vs Direct `18.01`) | `33.94 /` **`48.51 MiB/s`** (**`4.9×`**) | `422.3 /` **`417.5`** `/ 452.0 ms` | `33.6%` | `187.8 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`, Tokyo) | **`36.08 MiB/s`** | `22.70 /` **`37.88 MiB/s`** (**`3.8×`**) | `276.2 /` **`262.9`** `/ 356.8 ms` | `28.4%` | `189.6 MiB` |
| **JP VPS B** (`5000M`, `fastcgo`, Tokyo) | **`31.24 MiB/s`** | `26.04 /` **`33.28 MiB/s`** (**`3.3×`**) | `337.5 /` **`346.6`** `/ 366.6 ms` | `27.4%` | `163.0 MiB` |
| **JP VPS C** (`1000M`, `fastcgo`, Tokyo) | **`25.42 MiB/s`** | `28.72 /` **`29.07 MiB/s`** (**`2.9×`**) | `303.1 /` **`293.1`** `/ 350.5 ms` | `23.6%` | `207.0 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`, Tokyo) | **`7.69 MiB/s`** | **`28.10`** `/ 27.64 MiB/s` (**`2.8×`**) | `483.8 /` **`452.5`** `/ 672.0 ms` | `12.1%` | `208.6 MiB` |
| **HK VPS C** (`200M`, `fastcgo`, Tokyo) | **`7.87 MiB/s`** | **`15.56`** `/ 14.81 MiB/s` (**`1.6×`**) | `203.6 /` **`171.0`** `/ 319.0 ms` | `17.6%` | `208.7 MiB` |
| **HK VPS B** (`300M`, `fastcgo`, Tokyo) | **`7.36 MiB/s`** | `9.48 /` **`10.73 MiB/s`** (**`1.1×`**) | `293.7 /` **`249.5`** `/ 472.0 ms` | `19.6%` | `208.7 MiB` |
| **US VPS B** (`200M`, `static`, US-West) | **`7.70 MiB/s`** | `6.88 /` **`7.22 MiB/s`** | `463.0 /` **`445.4`** `/ 670.5 ms` | `14.6%` | `166.7 MiB` |

*Note: Gateway CPU in the table above was sampled under default `turbo = auto` (`1.8 GHz` base clock). Final 8-endpoint Linux gateway RSS (16 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`208.7 MiB`** (`166.9 MiB` after idle trim). Every node outperformed Direct TCP+TLS on `64 KiB` median latency (`171.0–452.5 ms` vs Direct `990.1 ms`), and 7 of 8 nodes beat Direct `CF 50 MiB` (`1.1×–4.9×`, up to `48.51 MiB/s` / `407 Mbps` single-stream).*

### Asymmetric Home-Fiber Upload & Concurrent Loaded Latency (`v2.0.3`, `JP VPS B`, ~50M ISP Uplink)

| Metric | Direct TCP+TLS (No Proxy) | `v2.0.3` (`max_up: 60`, Bidirectional Express Lane) |
| :--- | :---: | :---: |
| **`20 MiB` Single-Stream HTTPS Upload** | `4.89 MB/s` (`~39.1 Mbps`) | **`4.41–4.49 MB/s`** (`~35.3–35.9 Mbps`, `92%` of Direct) |
| **Concurrent `generate_204` Latency During Full Upload (`n=10`)** | — | **`607.5 ms` med / `1,157.4 ms` max** (`min 319.3 ms`) |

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
