# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS downloads on `v1.6.4` (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `aes-128-gcm`, TLS 1.3 camouflage, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use `client ↔ router ↔ server` with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk download.
- *Note: Controlled `netns` runs execute on the host's Linux `powersave` CPU governor (`400–4800 MHz`), which inflates nominal CPU% at light `100 Mbit/s` load compared with fixed-frequency VPS instances.*

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`78.4 Mbit/s`** | `×1.18` | `215.1 / 135.0 / 822.9 ms` | `30.2 / 20.6%` | `51.6 / 50.5 MiB` |
| **1%** | **`74.4 Mbit/s`** | `×1.30` | `242.2 / 134.1 / 1205.9 ms` | `31.9 / 21.0%` | `51.2 / 42.0 MiB` |
| **5%** | **`68.9 Mbit/s`** | `×1.33` | `198.7 / 137.5 / 610.7 ms` | `31.6 / 21.6%` | `56.0 / 45.7 MiB` |
| **10%** | **`70.2 Mbit/s`** | `×1.53` | `214.1 / 135.0 / 930.8 ms` | `31.1 / 22.2%` | `53.4 / 41.0 MiB` |
| **20%** | **`68.3 Mbit/s`** | `×1.68` | `234.0 / 133.2 / 1013.7 ms` | `31.6 / 22.4%` | `49.3 / 47.7 MiB` |
| **30%** | **`62.5 Mbit/s`** | `×2.00` | `208.3 / 140.8 / 828.9 ms` | `34.0 / 21.9%` | `46.0 / 45.0 MiB` |
| **40%** | **`68.0 Mbit/s`** | `×2.26` | `345.9 / 144.3 / 1790.6 ms` | `37.5 / 23.2%` | `45.3 / 50.3 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,354.7 Mbit/s`** | `×1.10` | `20.7 / 19.1 ms` | `267.2 / 207.6%` | `124.7 / 195.5 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,390.8 Mbit/s`** | `×1.09` | `17.9 / 13.6 ms` | `267.7 / 206.0%` | `131.9 / 218.2 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`, `e3b9a46`) | **`2,071.3 Mbit/s`** | `×1.11` | `—` | `96.1 / 65.0%` | `55.4 / 72.1 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`767.2 Mbit/s`** | `×1.13` | `70.6 / 53.8 ms` | `54.4 / 34.3%` | `64.6 / 71.0 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`697.5 Mbit/s`** | `×1.43` | `106.6 / 57.7 ms` | `61.1 / 35.7%` | `68.1 / 73.5 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`333.9 Mbit/s`** | `×1.17` | `184.9 / 133.9 ms` | `35.2 / 27.5%` | `63.3 / 71.2 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`310.9 Mbit/s`** | `×1.43` | `201.4 / 136.1 ms` | `41.1 / 28.8%` | `68.5 / 70.0 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`415.1 Mbit/s`** | `×1.66` | `251.6 / 134.5 ms` | `44.2 / 30.0%` | `66.1 / 72.7 MiB` |

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` | Default `bw=250` |
| :---: | :---: | :---: |
| **20M / 0%** | `13.9 Mbit/s` (`×1.44`) | `12.9 Mbit/s` (`×1.38`) |
| **50M / 0%** | `36.3 Mbit/s` (`×1.30`) | `36.9 Mbit/s` (`×1.20`) |
| **100M / 0%** | `76.3 Mbit/s` (`×1.20`) | `70.4 Mbit/s` (`×1.22`) |
| **200M / 0%** | `153.5 Mbit/s` (`×1.16`) | `150.1 Mbit/s` (`×1.16`) |
| **500M / 0%** | `223.8 Mbit/s` (`×1.13`)\* | `242.9 Mbit/s` (`×1.14`) |
| **20M / 10%** | `13.3 Mbit/s` (`×1.68`) | `11.5 Mbit/s` (`×1.73`) |
| **50M / 10%** | `33.8 Mbit/s` (`×1.59`) | `34.7 Mbit/s` (`×1.66`) |
| **100M / 10%** | `65.9 Mbit/s` (`×1.44`) | `65.8 Mbit/s` (`×1.52`) |
| **200M / 10%** | `125.3 Mbit/s` (`×1.43`) | `130.2 Mbit/s` (`×1.44`) |
| **500M / 10%** | `298.0 Mbit/s` (`×1.44`) | `243.1 Mbit/s` (`×1.43`) |

*\*Measured on `e3b9a46` after monotonic OOB loss reporting and unsigned underflow guards eliminated spurious `ext-loss` escalation.*

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | `167.2 Mbit/s` (`19.93 MiB/s`) | `×1.12` | `149.5 / 148.2 ms` | `41.6 / 25.2%` | `63.9 / 58.6 MiB` |
| **0%** | Warm | `154.2 Mbit/s` (`18.38 MiB/s`) | `×1.10` | `145.8 / 145.9 ms` | `35.5 / 20.8%` | `61.8 / 62.2 MiB` |
| **0%** | Wait `30 s` | `155.3 Mbit/s` (`18.52 MiB/s`) | `×1.13` | `134.9 / 135.9 ms` | `34.3 / 20.4%` | `62.0 / 63.4 MiB` |
| **10%** | Cold | `128.3 Mbit/s` (`15.30 MiB/s`) | `×1.41` | `152.3 / 152.7 ms` | `39.3 / 24.7%` | `60.0 / 56.3 MiB` |
| **10%** | Warm | `148.4 Mbit/s` (`17.69 MiB/s`) | `×1.44` | `171.8 / 135.3 ms` | `38.3 / 25.6%` | `61.6 / 55.9 MiB` |
| **10%** | Wait `30 s` | `138.6 Mbit/s` (`16.52 MiB/s`) | `×1.43` | `135.1 / 135.8 ms` | `43.1 / 27.5%` | `66.0 / 62.4 MiB` |

> Tip: Set `kcp.max_bandwidth_mbps` on both sides to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v1.6.4`, `1-stream` HTTPS vs Direct TCP+TLS)

**Direct TCP+TLS baseline (no proxy, `1-stream`)**:
- `1 GiB (30 s)` OVH EU average: **`9.63 MiB/s`** (`80.8 Mbit/s`, `288 MiB` in `30.0 s`)
- `CF 50 MiB` (`30 s` cap): **`0.79 MiB/s`**
- `10× 64 KiB` CF: **`1,232.3 ms` avg / `906.6 ms` med / `3,243.9 ms` max**

### IPv4 Nodes (`1 GiB / 30 s` Avg, `CF 50 MiB`, `10× 64 KiB`, CPU & RSS)

| Anonymized Node | `1 GiB (30 s)` Cold / Warm / Wait `30 s` | `CF 50 MiB` Cold / Warm (vs Direct `0.79`) | `64 KiB` Avg Cold / Warm / Wait `30 s` | CPU (`srv / cli`, Warm `1G`) | RSS (`srv / cli`, Warm `1G`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `fastcgo`) | `20.76 / 22.60 / 19.79 MiB/s` | **`24.06 / 23.98 MiB/s` (`30.4×`)** | `449.3 / 474.0 / 421.4 ms` | `15.1 / 33.2%` | `88.6 / 107.4 MiB` |
| **JP VPS B** (`2500M`, `fastcgo`) | `14.03 / 11.51 / 17.05 MiB/s` | **`17.61 / 16.20 MiB/s` (`20.5×`)** | `350.1 / 398.3 / 335.0 ms` | `15.9 / 33.3%` | `77.1 / 131.1 MiB` |
| **HK VPS C** (`200M`, `fastcgo`) | `15.41 / 15.87 / 14.56 MiB/s` | **`5.86 / 16.61 MiB/s` (`21.0×`)** | `690.2 / 173.9 / 151.2 ms` | `40.6 / 50.9%` | `43.8 / 116.9 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`) | `12.49 / 11.79 / 1.81 MiB/s`\* | **`5.24 / 14.87 MiB/s` (`18.8×`)** | `765.7 / 747.7 / 770.9 ms` | `13.0 / 45.5%` | `74.7 / 133.4 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`) | `4.94 / 8.47 / 7.52 MiB/s` | **`6.35 / 13.50 MiB/s` (`17.1×`)** | `615.4 / 627.5 / 539.5 ms` | `20.6 / 39.2%` | `56.5 / 114.2 MiB` |
| **HK VPS B** (`300M`, `fastcgo`) | `1.87 / 7.55 / 2.85 MiB/s` | **`2.65 / 8.71 MiB/s` (`11.0×`)** | `621.7 / 741.9 / 633.3 ms` | `22.2 / 32.6%` | `54.3 / 134.2 MiB` |
| **US VPS B** (`200M`, `static`) | `5.64 / 6.48 / 6.28 MiB/s` | **`6.05 / 6.67 MiB/s` (`8.4×`)** | `553.8 / 680.2 / 482.0 ms` | `20.8 / 37.1%` | `51.8 / 140.1 MiB` |

*\*Transient public-path dip on the Wait `30 s` round (`CPU 4.1 / 16.6%`).*

All 7 nodes negotiated `cipher=aes-128-gcm` and `stream_fec=true` with zero `panic`/`fatal` entries. Final 7-endpoint Linux gateway RSS (14 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux` after full test run): **`140.1 MiB`**.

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
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`28.83 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`36.83 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.66 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`404.4 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`515.0 ns/op`** | `0 B/op`, `0 allocs/op` |
