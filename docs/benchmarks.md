# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers on **`v2.0.1`** (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled for controlled `netns` and micro-benchmarks, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk transfer.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`83.1 Mbit/s`** | `×1.17` | `156.0 / 144.7 / 277.8 ms` | `7.5 / 4.6%` | `40.8 / 46.3 MiB` |
| **1%** | **`76.6 Mbit/s`** | `×1.27` | `139.8 / 138.0 / 147.2 ms` | `7.1 / 4.9%` | `40.5 / 42.7 MiB` |
| **5%** | **`72.0 Mbit/s`** | `×1.34` | `167.1 / 141.0 / 405.4 ms` | `6.7 / 5.0%` | `43.1 / 43.5 MiB` |
| **10%** | **`66.5 Mbit/s`** | `×1.44` | `145.5 / 145.4 / 153.8 ms` | `6.5 / 4.5%` | `43.6 / 44.8 MiB` |
| **20%** | **`58.2 Mbit/s`** | `×1.66` | `146.7 / 148.5 / 153.4 ms` | `6.4 / 4.5%` | `43.8 / 43.3 MiB` |
| **30%** | **`50.1 Mbit/s`** | `×1.90` | `154.5 / 152.4 / 173.8 ms` | `6.2 / 4.2%` | `41.0 / 44.0 MiB` |
| **40%** | **`41.4 Mbit/s`** | `×2.27` | `167.1 / 150.5 / 319.7 ms` | `6.2 / 4.7%` | `41.5 / 50.1 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s` / `15 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,733.7 Mbit/s`** | `×1.89` | `18.6 / 16.3 ms` | `326.5 / 207.6%` | `140.2 / 235.3 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,876.4 Mbit/s`** | `×1.79` | `24.6 / 13.0 ms` | `326.5 / 208.8%` | `148.7 / 214.9 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`2,089.5 Mbit/s`** | `×1.15` | `10.1 / 9.2 ms` | `95.2 / 65.2%` | `55.9 / 54.1 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`1,611.9 Mbit/s`** | `×1.17` | `63.9 / 57.4 ms` | `89.5 / 54.1%` | `79.9 / 83.6 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`1,528.4 Mbit/s`** | `×1.44` | `50.2 / 50.2 ms` | `102.6 / 57.0%` | `82.1 / 74.3 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`553.3 Mbit/s`** | `×1.28` | `144.4 / 134.1 ms` | `28.9 / 19.4%` | `96.3 / 87.2 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`576.4 Mbit/s`** | `×1.57` | `133.0 / 133.3 ms` | `36.0 / 22.8%` | `100.5 / 84.5 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`544.4 Mbit/s`** | `×1.71` | `133.6 / 133.2 ms` | `37.1 / 22.9%` | `90.9 / 98.1 MiB` |
| **`200 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`, `15 s`) | **`335.5 Mbit/s`** | `×1.23` | `231.5 / 211.4 ms` | `18.7 / 12.5%` | `89.8 / 100.0 MiB` |
| **`200 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`289.8 Mbit/s`** | `×1.66` | `237.3 / 213.6 ms` | `19.2 / 12.5%` | `85.5 / 82.8 MiB` |
| **`200 ms`, `20%`** | `auto` (`bw=500`, `15 s`) | **`253.8 Mbit/s`** | `×2.22` | `255.3 / 213.2 ms` | `20.4 / 12.3%` | `88.7 / 98.5 MiB` |

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` (`max_bandwidth_mbps=rate`) | Default `bw=250` (unset ceiling) |
| :---: | :---: | :---: |
| **20M / 0%** | **`16.5 Mbit/s`** (`×1.18`) | `11.3 Mbit/s` (`×1.55`) |
| **50M / 0%** | **`41.2 Mbit/s`** (`×1.18`) | `35.9 Mbit/s` (`×1.40`) |
| **100M / 0%** | **`81.4 Mbit/s`** (`×1.17`) | `73.5 Mbit/s` (`×1.29`) |
| **200M / 0%** | **`160.4 Mbit/s`** (`×1.17`) | `140.0 Mbit/s` (`×1.19`) |
| **500M / 0%** | **`383.7 Mbit/s`** (`×1.16`) | `248.0 Mbit/s` (`×1.68`) |
| **20M / 10%** | **`13.8 Mbit/s`** (`×1.44`) | `10.3 Mbit/s` (`×1.88`) |
| **50M / 10%** | **`33.9 Mbit/s`** (`×1.44`) | `28.6 Mbit/s` (`×1.57`) |
| **100M / 10%** | **`66.2 Mbit/s`** (`×1.44`) | `66.3 Mbit/s` (`×1.48`) |
| **200M / 10%** | **`131.1 Mbit/s`** (`×1.44`) | `117.9 Mbit/s` (`×1.49`) |
| **500M / 10%** | **`290.7 Mbit/s`** (`×1.44`) | `233.7 Mbit/s` (`×2.02`) |

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `200 Mbit/s` Cap, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | **`170.3 Mbit/s`** (`20.30 MiB/s`) | `×1.15` | `130.6 / 129.5 ms` | `11.0 / 6.7%` | `47.8 / 54.6 MiB` |
| **0%** | Warm | **`174.7 Mbit/s`** (`20.82 MiB/s`) | `×1.14` | `143.6 / 144.7 ms` | `12.3 / 7.8%` | `58.1 / 66.8 MiB` |
| **0%** | Wait `30 s` | **`173.3 Mbit/s`** (`20.66 MiB/s`) | `×1.15` | `132.1 / 129.8 ms` | `11.0 / 7.1%` | `62.2 / 67.0 MiB` |
| **10%** | Cold | **`136.0 Mbit/s`** (`16.21 MiB/s`) | `×1.43` | `134.8 / 136.5 ms` | `10.4 / 6.5%` | `51.3 / 47.2 MiB` |
| **10%** | Warm | **`138.2 Mbit/s`** (`16.47 MiB/s`) | `×1.44` | `149.6 / 151.2 ms` | `11.9 / 7.7%` | `58.0 / 55.2 MiB` |
| **10%** | Wait `30 s` | **`138.8 Mbit/s`** (`16.55 MiB/s`) | `×1.43` | `137.6 / 137.3 ms` | `10.8 / 6.6%` | `62.1 / 61.3 MiB` |

> Tip: Set `kcp.max_bandwidth_mbps` (and `max_down_bandwidth_mbps` / `max_up_bandwidth_mbps` on asymmetric home lines) to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v2.0.0`, Evening Peak `1-stream` HTTPS vs Direct TCP+TLS)

All 7 VPS nodes run `v2.0.0` on `:443` (`share_port: true` with Caddy, PQ `X25519MLKEM768` + `v2` envelope, `cipher: auto` negotiating `aes-128-gcm`, `StreamFEC` enabled). The 7-endpoint Linux gateway sets top-level `kcp.max_bandwidth_mbps: 1000` and `kcp.max_up_bandwidth_mbps: 60` (matching the local ~50 Mbps asymmetric ISP uplink while preserving full 1000 Mbps downlink).

**Direct TCP+TLS baseline (no proxy, `1-stream`, 20:45 local evening peak)**:
- `1 GiB (20 s)` OVH EU average: **`3.49 MiB/s`**
- `CF 50 MiB`: **`0.46 MiB/s`** (`9.1 MiB` in `20.0 s`)
- `10× 64 KiB` CF (`n=10`): **`1,120.4 ms` avg / `1,031.5 ms` med / `1,995.9 ms` max**

### IPv4 Nodes (`1 GiB / 20 s` Avg, `CF 50 MiB`, `10× 64 KiB`, Gateway CPU & RSS)

| Anonymized Node | `1 GiB (20 s)` Avg (vs Direct `3.49`) | `CF 50 MiB` T1 / T2 (vs Direct `0.46`) | `64 KiB` Avg / Med / Max (vs Direct `1,031.5`) | Gateway CPU (`20 s`, `1.8 GHz`) | Gateway RSS |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `fastcgo`) | **`24.86 MiB/s`** (**`7.1×`**) | `16.94 /` **`34.67 MiB/s`** (**`75.4×`**) | `435.6 /` **`418.6`** `/ 581.1 ms` | `24.1%` | `130.6 MiB` |
| **JP VPS B** (`2500M`, `fastcgo`) | **`19.86 MiB/s`** (**`5.7×`**) | `20.18 /` **`26.86 MiB/s`** (**`58.4×`**) | `393.2 /` **`346.4`** `/ 549.8 ms` | `36.0%` | `179.6 MiB` |
| **HK VPS C** (`200M`, `fastcgo`) | **`12.85 MiB/s`** (**`3.7×`**) | **`15.29`** `/ 14.71 MiB/s` (**`33.2×`**) | `207.2 /` **`188.0`** `/ 363.4 ms` | `23.3%` | `198.4 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`) | **`6.32 MiB/s`** (**`1.8×`**) | `3.43 /` **`7.25 MiB/s`** (**`15.8×`**) | `598.3 /` **`554.2`** `/ 828.3 ms` | `16.4%` | `174.3 MiB` |
| **US VPS B** (`200M`, `static`) | **`6.23 MiB/s`** (**`1.8×`**) | **`6.47`** `/ 5.73 MiB/s` (**`14.1×`**) | `395.0 /` **`384.1`** `/ 424.5 ms` | `13.8%` | `164.9 MiB` |
| **HK VPS B** (`300M`, `fastcgo`) | **`3.88 MiB/s`** (**`1.1×`**) | **`5.68`** `/ 4.13 MiB/s` (**`12.3×`**) | `530.5 /` **`488.7`** `/ 694.0 ms` | `14.4%` | `198.8 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`) | **`3.13 MiB/s`** | `3.74 /` **`4.82 MiB/s`** (**`10.5×`**) | `1,037.9 /` **`955.1`** `/ 1,937.0 ms` | `13.0%` | `187.6 MiB` |

*Note: Gateway CPU in the table above was sampled under default `turbo = auto` (`1.8 GHz` base clock). Final 7-endpoint Linux gateway RSS (14 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`175.4 MiB`**.*

### Asymmetric Home-Fiber Upload & Concurrent Loaded Latency (`v2.0.0`, `JP VPS B`, ~50M ISP Uplink)

| Metric | Direct TCP+TLS (No Proxy) | `v2.0.0` (`max_up: 60`, Bidirectional Express Lane) |
| :--- | :---: | :---: |
| **`20 MiB` Single-Stream HTTPS Upload** | `5.11 MB/s` (`~40.9 Mbps`) | **`4.13–5.19 MB/s`** (`~33.0–41.5 Mbps`, near physical uplink limit) |
| **Concurrent `generate_204` Latency During Full Upload (`n=17`)** | — | **`147.7 ms` med / `206.6 ms` max** (`min 137.3 ms`, zero bufferbloat spikes) |

### Native IPv6 Tunnels (reference baseline, 25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`v2.0.1`, `1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + AVX2 Checksum) | **`45.90 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`49.21 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`, AVX2) | **`35.36 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`, `v2` envelope + VAES+VPCLMULQDQ) | **`459.1 / 511.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.00 ns/op`) | **`3.149 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`26.70 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`38.07 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Cauchy28` (`Cauchy4_GFNI` / `Cauchy4_AVX2`, 1-to-4 fused Cauchy) | **`1,548 / 2,760 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.94 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`413.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`522.1 ns/op`** | `0 B/op`, `0 allocs/op` |
