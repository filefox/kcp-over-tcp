# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS downloads on `v1.7.0` (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled, `aes-128-gcm`, TLS 1.3 camouflage, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use `client ↔ router ↔ server` with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk download.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`81.4 Mbit/s`** | `×1.14` | `221.4 / 181.4 / 438.3 ms` | `6.9 / 4.2%` | `51.6 / 45.8 MiB` |
| **1%** | **`76.4 Mbit/s`** | `×1.29` | `232.0 / 132.5 / 1139.8 ms` | `7.1 / 4.4%` | `55.3 / 42.2 MiB` |
| **5%** | **`70.2 Mbit/s`** | `×1.31` | `183.4 / 129.9 / 537.5 ms` | `6.9 / 4.2%` | `49.2 / 48.8 MiB` |
| **10%** | **`71.2 Mbit/s`** | `×1.51` | `267.0 / 133.4 / 1477.1 ms` | `7.3 / 4.3%` | `46.9 / 43.3 MiB` |
| **20%** | **`68.8 Mbit/s`** | `×1.62` | `266.7 / 134.6 / 1306.0 ms` | `7.3 / 4.6%` | `46.1 / 45.1 MiB` |
| **30%** | **`62.7 Mbit/s`** | `×1.98` | `202.7 / 137.7 / 810.1 ms` | `7.7 / 4.6%` | `45.8 / 45.4 MiB` |
| **40%** | **`69.6 Mbit/s`** | `×2.23` | `296.3 / 135.4 / 1505.2 ms` | `8.5 / 5.0%` | `45.5 / 49.7 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,367.7 Mbit/s`** | `×1.09` | `16.2 / 13.4 ms` | `269.0 / 207.0%` | `135.1 / 215.4 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,383.5 Mbit/s`** | `×1.09` | `20.2 / 16.6 ms` | `267.1 / 204.5%` | `132.3 / 211.3 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`2,089.6 Mbit/s`** | `×1.11` | `21.3 / 15.0 ms` | `92.7 / 60.0%` | `55.8 / 65.7 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`726.6 Mbit/s`** | `×1.12` | `65.9 / 54.1 ms` | `34.6 / 23.2%` | `74.2 / 70.5 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`1,002.3 Mbit/s`** | `×1.43` | `81.9 / 50.2 ms` | `62.6 / 36.9%` | `68.0 / 59.8 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`273.2 Mbit/s`** | `×1.13` | `209.4 / 131.7 ms` | `12.6 / 9.0%` | `60.8 / 65.8 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`299.4 Mbit/s`** | `×1.45` | `232.8 / 130.1 ms` | `18.5 / 12.2%` | `66.0 / 66.6 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`311.3 Mbit/s`** | `×1.63` | `428.9 / 133.6 ms` | `19.8 / 13.3%` | `67.7 / 68.2 MiB` |

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` | Default `bw=250` |
| :---: | :---: | :---: |
| **20M / 0%** | `15.5 Mbit/s` (`×1.27`) | `13.3 Mbit/s` (`×1.49`) |
| **50M / 0%** | `38.2 Mbit/s` (`×1.18`) | `35.1 Mbit/s` (`×1.24`) |
| **100M / 0%** | `74.7 Mbit/s` (`×1.22`) | `79.6 Mbit/s` (`×1.18`) |
| **200M / 0%** | `140.8 Mbit/s` (`×1.13`) | `143.9 Mbit/s` (`×1.15`) |
| **500M / 0%** | `241.6 Mbit/s` (`×1.12`) | `243.4 Mbit/s` (`×1.13`) |
| **20M / 10%** | `13.6 Mbit/s` (`×1.71`) | `12.2 Mbit/s` (`×1.70`) |
| **50M / 10%** | `35.2 Mbit/s` (`×1.53`) | `34.7 Mbit/s` (`×1.64`) |
| **100M / 10%** | `69.2 Mbit/s` (`×1.53`) | `66.0 Mbit/s` (`×1.47`) |
| **200M / 10%** | `126.4 Mbit/s` (`×1.44`) | `129.5 Mbit/s` (`×1.42`) |
| **500M / 10%** | `264.2 Mbit/s` (`×1.42`) | `333.0 Mbit/s` (`×1.45`) |

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `200 Mbit/s` Cap, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | `150.8 Mbit/s` (`17.98 MiB/s`) | `×1.11` | `144.5 / 143.8 ms` | `9.6 / 5.8%` | `66.0 / 60.1 MiB` |
| **0%** | Warm | `168.4 Mbit/s` (`20.08 MiB/s`) | `×1.11` | `142.4 / 143.0 ms` | `10.2 / 6.2%` | `64.0 / 57.6 MiB` |
| **0%** | Wait `30 s` | `172.3 Mbit/s` (`20.54 MiB/s`) | `×1.12` | `130.8 / 130.0 ms` | `10.6 / 6.2%` | `66.3 / 63.0 MiB` |
| **10%** | Cold | `146.3 Mbit/s` (`17.45 MiB/s`) | `×1.43` | `153.3 / 145.9 ms` | `10.8 / 6.4%` | `63.7 / 56.3 MiB` |
| **10%** | Warm | `143.5 Mbit/s` (`17.10 MiB/s`) | `×1.43` | `179.5 / 148.2 ms` | `11.0 / 6.5%` | `59.9 / 56.4 MiB` |
| **10%** | Wait `30 s` | `150.7 Mbit/s` (`17.97 MiB/s`) | `×1.40` | `132.1 / 129.8 ms` | `11.5 / 6.9%` | `64.1 / 60.9 MiB` |

> Tip: Set `kcp.max_bandwidth_mbps` on both sides to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v1.7.0`, `1-stream` HTTPS vs Direct TCP+TLS)

**Direct TCP+TLS baseline (no proxy, `1-stream`)**:
- `1 GiB (30 s)` OVH EU average: **`2.01 MiB/s`** (`16.9 Mbit/s`, `60 MiB` in `30.0 s`)
- `CF 50 MiB`: **`7.50 MiB/s`** (`6.66 s`)
- `10× 64 KiB` CF: **`1,133.4 ms` avg / `915.6 ms` med / `1,977.9 ms` max**

### IPv4 Nodes (`1 GiB / 30 s` Avg, `CF 50 MiB`, `10× 64 KiB`, CPU & RSS)

| Anonymized Node | `1 GiB (30 s)` Cold / Warm / Wait `30 s` (vs Direct `2.01`) | `CF 50 MiB` Cold / Warm (vs Direct `7.50`) | `64 KiB` Med Cold / Warm / Wait `30 s` (Avg Warm) | CPU (`srv / cli`, Warm `1G`) | RSS (`srv / cli`, Warm `1G`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `fastcgo`) | `18.17 /` **`23.60`** `/ 17.94 MiB/s` (**`11.7×`**) | `25.04 /` **`25.95 MiB/s`** (**`3.5×`**) | `447.5 / 426.1 / 424.9 ms` (`514.8`) | `15.4 / 8.8%` | `82.6 / 99.0 MiB` |
| **JP VPS B** (`2500M`, `fastcgo`) | `17.11 / 12.11 /` **`20.27 MiB/s`** (**`10.1×`**) | `23.07 / 11.10 MiB/s` (`1.5×`) | `348.5 / 339.4 / 341.4 ms` (`384.2`) | `18.5 / 7.6%` | `80.4 / 126.8 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`) | **`17.19`** `/ 12.48 / 14.27 MiB/s` (**`8.6×`**) | `6.48 / 13.30 MiB/s` (`1.8×`) | `473.2 / 455.0 / 447.4 ms` (`514.7`) | `23.7 / 8.4%` | `76.8 / 145.0 MiB` |
| **HK VPS C** (`200M`, `fastcgo`) | `15.02 /` **`15.42`** `/ 12.44 MiB/s` (**`7.7×`**) | `16.19 / 14.28 MiB/s` (`1.9×`) | `146.0 / 141.8 / 142.9 ms` (`1224.3`)\* | `39.6 / 8.7%` | `50.1 / 133.9 MiB` |
| **HK VPS B** (`300M`, `fastcgo`) | `7.01 / 7.83 /` **`7.88 MiB/s`** (**`3.9×`**) | `7.85 / 8.00 MiB/s` (`1.1×`) | `657.5 / 531.4 / 526.0 ms` (`556.4`) | `24.3 / 8.1%` | `54.6 / 154.0 MiB` |
| **US VPS B** (`200M`, `static`) | **`7.36`** `/ 6.58 / 6.98 MiB/s` (**`3.7×`**) | `6.96 / 7.37 MiB/s` (`1.0×`) | `441.0 / 438.5 / 412.9 ms` (`528.8`) | `19.2 / 6.4%` | `59.4 / 156.9 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`) | `4.05 /` **`6.31`** `/ 4.49 MiB/s` (**`3.1×`**) | `4.75 / 7.70 MiB/s` (`1.0×`) | `842.8 / 1134.5 / 1007.4 ms` (`1296.1`) | `6.2 / 4.8%` | `54.1 / 132.5 MiB` |

*\*One `10.87 s` transient spike skewed the Warm `10×` mean; median remained `141.8 ms` (Cold avg `173.6 ms`, Wait `30 s` avg `149.7 ms`).*

All 7 nodes negotiated `cipher=aes-128-gcm` and `stream_fec=true` with zero `panic`/`fatal` entries. Gateway CPU stayed at **`4.8%–8.8%`** during Warm `1 GiB` transfers across all 7 nodes; final 7-endpoint Linux gateway RSS (14 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`158.5 MiB`**.

### Native IPv6 Tunnels (25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + 64-bit Checksum) | **`112.0 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`114.1 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`) | **`105.1 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`) | **`473.8 / 547.9 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.41 ns/op`) | **`3.231 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`27.09 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`37.15 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.97 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`410.9 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`514.8 ns/op`** | `0 B/op`, `0 allocs/op` |
