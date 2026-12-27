# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers on **`v2.0.0`** (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled for controlled `netns` and micro-benchmarks, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk transfer.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`83.3 Mbit/s`** | `×1.17` | `183.8 / 141.2 / 410.8 ms` | `7.5 / 4.8%` | `37.6 / 39.2 MiB` |
| **1%** | **`79.4 Mbit/s`** | `×1.22` | `137.5 / 137.4 / 147.8 ms` | `7.5 / 5.1%` | `41.5 / 39.6 MiB` |
| **5%** | **`73.9 Mbit/s`** | `×1.31` | `145.7 / 143.0 / 164.3 ms` | `6.9 / 5.0%` | `41.8 / 43.0 MiB` |
| **10%** | **`67.8 Mbit/s`** | `×1.43` | `146.8 / 145.5 / 157.2 ms` | `6.7 / 4.9%` | `40.0 / 37.7 MiB` |
| **20%** | **`57.8 Mbit/s`** | `×1.66` | `254.7 / 153.8 / 805.0 ms` | `6.2 / 4.1%` | `37.8 / 38.1 MiB` |
| **30%** | **`49.6 Mbit/s`** | `×1.94` | `147.6 / 148.2 / 156.8 ms` | `6.3 / 4.2%` | `37.3 / 39.5 MiB` |
| **40%** | **`40.4 Mbit/s`** | `×2.26` | `181.7 / 160.6 / 248.2 ms` | `6.1 / 4.1%` | `38.9 / 40.1 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s` / `15 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,581.7 Mbit/s`** | `×1.93` | `18.7 / 12.4 ms` | `325.7 / 207.8%` | `144.7 / 161.9 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,575.2 Mbit/s`** | `×1.95` | `14.2 / 14.5 ms` | `327.8 / 205.2%` | `141.3 / 169.5 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`2,079.2 Mbit/s`** | `×1.15` | `11.6 / 10.3 ms` | `98.2 / 65.5%` | `59.2 / 68.8 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`1,610.9 Mbit/s`** | `×1.18` | `56.4 / 50.1 ms` | `89.4 / 52.0%` | `83.3 / 77.0 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`1,439.0 Mbit/s`** | `×1.44` | `61.6 / 55.7 ms` | `96.5 / 53.1%` | `78.7 / 89.5 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`555.0 Mbit/s`** | `×1.37` | `130.1 / 129.4 ms` | `30.6 / 19.7%` | `90.8 / 98.5 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`602.2 Mbit/s`** | `×1.59` | `131.2 / 129.5 ms` | `38.9 / 24.1%` | `90.9 / 85.5 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`528.5 Mbit/s`** | `×1.98` | `131.7 / 131.0 ms` | `41.9 / 24.6%` | `81.9 / 86.8 MiB` |
| **`200 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`, `15 s`) | **`388.5 Mbit/s`** | `×1.17` | `233.7 / 213.2 ms` | `20.5 / 13.7%` | `82.9 / 90.2 MiB` |
| **`200 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`248.7 Mbit/s`** | `×1.47` | `210.5 / 209.6 ms` | `17.8 / 11.3%` | `76.8 / 94.5 MiB` |
| **`200 ms`, `20%`** | `auto` (`bw=500`, `15 s`) | **`265.7 Mbit/s`** | `×1.97` | `214.3 / 213.1 ms` | `20.8 / 12.7%` | `85.9 / 95.1 MiB` |

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` (`max_bandwidth_mbps=rate`) | Default `bw=250` (unset ceiling) |
| :---: | :---: | :---: |
| **20M / 0%** | **`16.7 Mbit/s`** (`×1.18`) | `10.8 Mbit/s` (`×1.63`) |
| **50M / 0%** | **`41.4 Mbit/s`** (`×1.17`) | `36.8 Mbit/s` (`×1.36`) |
| **100M / 0%** | **`81.4 Mbit/s`** (`×1.18`) | `68.2 Mbit/s` (`×1.30`) |
| **200M / 0%** | **`160.6 Mbit/s`** (`×1.17`) | `152.8 Mbit/s` (`×1.20`) |
| **500M / 0%** | **`379.6 Mbit/s`** (`×1.17`) | `227.0 Mbit/s` (`×1.87`) |
| **20M / 10%** | **`14.2 Mbit/s`** (`×1.40`) | `8.9 Mbit/s` (`×3.38`) |
| **50M / 10%** | **`33.0 Mbit/s`** (`×1.44`) | `31.9 Mbit/s` (`×1.87`) |
| **100M / 10%** | **`66.8 Mbit/s`** (`×1.44`) | `71.1 Mbit/s` (`×1.56`) |
| **200M / 10%** | **`131.2 Mbit/s`** (`×1.44`) | `126.0 Mbit/s` (`×1.52`) |
| **500M / 10%** | **`291.3 Mbit/s`** (`×1.46`) | `237.7 Mbit/s` (`×1.86`) |

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `200 Mbit/s` Cap, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | **`172.5 Mbit/s`** (`20.57 MiB/s`) | `×1.12` | `172.3 / 132.5 ms` | `11.0 / 7.0%` | `48.8 / 57.6 MiB` |
| **0%** | Warm | **`179.7 Mbit/s`** (`21.43 MiB/s`) | `×1.10` | `201.0 / 140.8 ms` | `11.8 / 8.0%` | `59.1 / 72.7 MiB` |
| **0%** | Wait `30 s` | **`171.4 Mbit/s`** (`20.44 MiB/s`) | `×1.13` | `158.1 / 130.0 ms` | `11.1 / 7.0%` | `61.2 / 72.7 MiB` |
| **10%** | Cold | **`137.8 Mbit/s`** (`16.42 MiB/s`) | `×1.42` | `135.7 / 136.7 ms` | `11.2 / 7.4%` | `48.9 / 59.8 MiB` |
| **10%** | Warm | **`145.2 Mbit/s`** (`17.31 MiB/s`) | `×1.37` | `147.0 / 145.0 ms` | `12.7 / 8.2%` | `61.3 / 77.6 MiB` |
| **10%** | Wait `30 s` | **`140.4 Mbit/s`** (`16.74 MiB/s`) | `×1.42` | `130.8 / 129.4 ms` | `11.2 / 7.6%` | `63.3 / 81.0 MiB` |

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

## 5. Zero-Allocation Micro-Benchmarks (`v2.0.0`, `1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + AVX2 Checksum) | **`46.42 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`49.66 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`, AVX2) | **`35.25 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`, `v2` envelope + VAES+VPCLMULQDQ) | **`469.1 / 505.7 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.64 ns/op`) | **`3.135 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`26.35 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`39.90 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Cauchy28` (`Cauchy4_GFNI` / `Cauchy4_AVX2`, 1-to-4 fused Cauchy) | **`1,596 / 2,962 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.88 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`442.1 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`525.4 ns/op`** | `0 B/op`, `0 allocs/op` |
