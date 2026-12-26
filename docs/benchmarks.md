# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS downloads on `v1.7.3` (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled, `aes-128-gcm`, TLS 1.3 camouflage, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` tests use `client ↔ router ↔ server` with `tc netem` on both router egress interfaces.

- **Wire cost (`×N`)**: server `veth` `tx_bytes` ÷ delivered HTTP payload bytes.
- **`64 KiB` latency**: mean / median of 10 sequential `64 KiB` HTTP responses (`max` shown where measured).
- **CPU / RSS**: process CPU (`100%` = 1 core) and `VmRSS` (`MiB`) during bulk download.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `15 s`)

| Loss (each way) | Throughput (`bw=100`) | Wire Cost | `64 KiB` (Avg / Med / Max) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | **`65.5 Mbit/s`** | `×1.20` | `251.3 / 265.1 / 361.1 ms` | `6.3 / 4.5%` | `54.3 / 58.1 MiB` |
| **1%** | **`69.1 Mbit/s`** | `×1.21` | `135.4 / 134.8 / 143.6 ms` | `6.5 / 4.1%` | `50.7 / 52.6 MiB` |
| **5%** | **`72.2 Mbit/s`** | `×1.30` | `140.4 / 140.7 / 145.6 ms` | `7.0 / 4.5%` | `50.7 / 55.4 MiB` |
| **10%** | **`66.8 Mbit/s`** | `×1.51` | `184.9 / 144.8 / 364.8 ms` | `7.0 / 4.3%` | `47.9 / 47.9 MiB` |
| **20%** | **`49.8 Mbit/s`** | `×1.78` | `136.0 / 133.8 / 146.7 ms` | `6.3 / 4.5%` | `54.0 / 50.1 MiB` |
| **30%** | **`59.8 Mbit/s`** | `×1.93` | `163.5 / 147.0 / 261.6 ms` | `7.4 / 4.7%` | `47.8 / 55.0 MiB` |
| **40%** | **`56.7 Mbit/s`** | `×2.34` | `145.3 / 137.4 / 181.7 ms` | `7.6 / 4.6%` | `52.9 / 64.8 MiB` |

---

## 2. Unlimited Peak Throughput (No Rate Cap, `12 s` / `15 s`)

| Scenario | Config | Throughput | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :--- | :--- | ---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`static`) | **`3,325.2 Mbit/s`** | `×1.10` | `23.0 / 12.7 ms` | `259.6 / 202.0%` | `129.5 / 225.1 MiB` |
| **`0 ms`, `0%`** | `stripe=3` unpaced (`fastcgo`) | **`3,331.8 Mbit/s`** | `×1.09` | `21.1 / 15.5 ms` | `258.9 / 201.9%` | `133.6 / 216.5 MiB` |
| **`0 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`2,094.6 Mbit/s`** | `×1.14` | `10.0 / 9.5 ms` | `92.8 / 65.0%` | `58.2 / 57.4 MiB` |
| **`40 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`1,392.2 Mbit/s`** | `×1.14` | `51.6 / 51.6 ms` | `74.5 / 46.3%` | `90.3 / 81.3 MiB` |
| **`40 ms`, `10%`** | `auto` (`bw=600`) | **`914.6 Mbit/s`** | `×1.44` | `53.7 / 53.8 ms` | `61.2 / 38.1%` | `84.5 / 98.8 MiB` |
| **`120 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`) | **`545.3 Mbit/s`** | `×1.12` | `131.7 / 130.7 ms` | `26.7 / 18.6%` | `88.7 / 91.5 MiB` |
| **`120 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`781.6 Mbit/s`** | `×1.44` | `130.1 / 129.6 ms` | `45.8 / 30.4%` | `103.1 / 94.6 MiB` |
| **`120 ms`, `20%`** | `auto` (`bw=500`) | **`578.6 Mbit/s`** | `×1.64` | `132.2 / 131.3 ms` | `37.6 / 24.5%` | `90.3 / 97.4 MiB` |
| **`200 ms`, `0%`** | `auto` (`fastcgo`, `auto_tune`, `15 s`) | **`408.1 Mbit/s`** | `×1.17` | `274.8 / 212.0 ms` | `20.2 / 14.3%` | `92.1 / 95.8 MiB` |
| **`200 ms`, `10%`** | `auto` (`bw=600`, `15 s`) | **`436.1 Mbit/s`** | `×1.45` | `210.9 / 210.6 ms` | `26.3 / 17.7%` | `95.2 / 100.9 MiB` |
| **`200 ms`, `20%`** | `auto` (`bw=500`, `15 s`)\* | **`342.1 Mbit/s`** | `×1.68` | `213.2 / 212.8 ms` | `23.8 / 15.5%` | `81.7 / 92.6 MiB` |

*\*The initial batch run hit one transient `81.2 Mbit/s` outlier; a 3-trial re-test measured `342.1 / 265.6 / 507.1 Mbit/s` (median trial shown above).*

---

## 3. Bandwidth Scaling & Lifecycle (`120 ms` RTT)

### Scaling Sweep (`20M–500M`, `12 s`)

| Rate / Loss | `bw=rate` | Default `bw=250` |
| :---: | :---: | :---: |
| **20M / 0%** | `14.9 Mbit/s` (`×1.39`) | `12.8 Mbit/s` (`×1.42`) |
| **50M / 0%** | `34.7 Mbit/s` (`×1.35`) | `33.0 Mbit/s` (`×1.24`) |
| **100M / 0%** | `63.9 Mbit/s` (`×1.19`) | `74.6 Mbit/s` (`×1.27`) |
| **200M / 0%** | `139.7 Mbit/s` (`×1.23`) | `122.5 Mbit/s` (`×1.15`) |
| **500M / 0%** | `285.5 Mbit/s` (`×1.20`) | `346.6 Mbit/s` (`×1.17`) |
| **20M / 10%** | `13.1 Mbit/s` (`×1.57`) | `10.9 Mbit/s` (`×1.81`) |
| **50M / 10%** | `32.2 Mbit/s` (`×1.49`) | `34.3 Mbit/s` (`×1.46`) |
| **100M / 10%** | `50.8 Mbit/s` (`×1.54`) | `63.2 Mbit/s` (`×1.44`) |
| **200M / 10%** | `126.0 Mbit/s` (`×1.44`) | `118.2 Mbit/s` (`×1.48`) |
| **500M / 10%** | `311.1 Mbit/s` (`×1.46`) | `341.9 Mbit/s` (`×1.47`) |

### Cold / Warm / Wait `30 s` Lifecycle (`1 GiB / 30 s` Avg, `10× 64 KiB`, `200 Mbit/s` Cap, `120 ms` RTT)

| Loss | Phase | `1 GiB (30 s)` Avg | Wire Cost | `64 KiB` (Avg / Med) | CPU (`srv / cli`) | RSS (`srv / cli`) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| **0%** | Cold | `151.7 Mbit/s` (`18.08 MiB/s`) | `×1.13` | `144.0 / 144.9 ms` | `10.2 / 6.6%` | `70.0 / 70.8 MiB` |
| **0%** | Warm | `160.4 Mbit/s` (`19.12 MiB/s`) | `×1.10` | `181.9 / 130.3 ms` | `10.4 / 6.2%` | `77.0 / 71.6 MiB` |
| **0%** | Wait `30 s` | `174.1 Mbit/s` (`20.75 MiB/s`) | `×1.12` | `132.4 / 129.9 ms` | `12.9 / 9.3%` | `86.1 / 95.7 MiB` |
| **10%** | Cold | `150.0 Mbit/s` (`17.88 MiB/s`) | `×1.40` | `148.5 / 139.5 ms` | `11.3 / 7.0%` | `61.6 / 64.0 MiB` |
| **10%** | Warm | `131.3 Mbit/s` (`15.65 MiB/s`) | `×1.43` | `144.5 / 145.1 ms` | `11.0 / 6.6%` | `64.3 / 63.5 MiB` |
| **10%** | Wait `30 s` | `153.4 Mbit/s` (`18.29 MiB/s`) | `×1.36` | `130.2 / 129.5 ms` | `13.8 / 10.0%` | `76.6 / 92.2 MiB` |

> Tip: Set `kcp.max_bandwidth_mbps` on both sides to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v1.7.3`, Late-Evening Peak `1-stream` HTTPS vs Direct TCP+TLS)

**Direct TCP+TLS baseline (no proxy, `1-stream`)**:
- `1 GiB (30 s)` OVH EU average: **timed out** (`0.00 MiB/s`, `code=000`, `30.0 s`)
- `CF 50 MiB`: **`0.15 MiB/s`** (`4.4 MiB` in `30.0 s`)
- `10× 64 KiB` CF (`n=10` valid): **`1,579.3 ms` avg / `1,535.9 ms` med / `2,835.6 ms` max**

### IPv4 Nodes (`1 GiB / 30 s` Avg, `CF 50 MiB`, `10× 64 KiB`, CPU & RSS)

| Anonymized Node | `1 GiB (30 s)` Cold / Warm / Wait `30 s` (Direct timed out) | `CF 50 MiB` Cold / Warm (vs Direct `0.15`) | `64 KiB` Med Cold / Warm / Wait `30 s` (Avg Warm) | CPU (`srv / cli`, Warm `1G`) | RSS (`srv / cli`, Warm `1G`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **US VPS A** (`1000M`, `fastcgo`) | `25.59 / 22.16 /` **`26.58 MiB/s`** | **`37.33`** `/ 20.68 MiB/s` (**`248.9×`**) | `433.8 / 429.5 / 415.0 ms` (`494.3`) | `16.3 / 9.8%` | `94.7 / 180.5 MiB` |
| **JP VPS B** (`2500M`, `fastcgo`) | `19.94 / 18.90 /` **`19.95 MiB/s`** | **`35.22`** `/ 32.75 MiB/s` (**`234.8×`**) | `415.8 / 316.6 / 330.7 ms` (`324.6`) | `28.7 / 9.8%` | `92.6 / 99.6 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`) | `6.02 / 6.96 /` **`10.11 MiB/s`** | `7.08 /` **`7.45 MiB/s`** (**`49.7×`**) | `807.4 / 767.1 / 776.7 ms` (`843.6`) | `8.4 / 6.2%` | `55.8 / 187.9 MiB` |
| **HK VPS C** (`200M`, `fastcgo`) | **`9.65`** `/ 9.60 / 9.10 MiB/s` | **`10.28`** `/ 10.05 MiB/s` (**`68.5×`**) | `233.6 / 149.2 / 220.3 ms` (`179.0`) | `32.9 / 7.5%` | `40.5 / 179.5 MiB` |
| **HK VPS B** (`300M`, `fastcgo`) | `7.47 / 7.52 /` **`7.63 MiB/s`** | **`7.65`** `/ 4.97 MiB/s` (**`51.0×`**) | `510.3 / 582.2 / 495.0 ms` (`760.2`) | `21.4 / 8.1%` | `54.6 / 137.1 MiB` |
| **US VPS B** (`200M`, `static`) | `5.57 /` **`5.83`** `/ 5.30 MiB/s` | **`5.98`** `/ 5.64 MiB/s` (**`39.9×`**) | `437.1 / 432.6 / 381.5 ms` (`448.1`) | `16.9 / 5.4%` | `53.6 / 152.3 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`) | **`5.23`** `/ 4.29 / 1.50 MiB/s` | **`5.54`** `/ 3.31 MiB/s` (**`36.9×`**) | `662.6 / 665.1 / 582.6 ms` (`727.3`) | `16.6 / 4.7%` | `56.5 / 147.6 MiB` |

*Note: Cold `10× 64 KiB` on JP VPS B included one transient spike (`5.10 s`), raising its Cold mean to `943.4 ms` while median stayed `415.8 ms`. The gateway sets top-level `kcp.max_bandwidth_mbps: 1000`, clamping JP VPS B's negotiated ceiling to `1000 Mbps`. This WAN run occurred during heavy 23:00 local-time congestion (direct OVH EU timed out at `30 s`, direct `CF 50 MiB` ran at `0.15 MiB/s`).*

All 7 nodes negotiated `cipher=aes-128-gcm` and `stream_fec=true` from a true cold start (cleared `fec-memory.json`) with zero `panic`/`fatal` entries. Gateway CPU stayed at **`4.7%–9.8%`** during Warm `1 GiB` transfers across all 7 nodes; final 7-endpoint Linux gateway RSS (14 VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`154.6 MiB`**.

### Native IPv6 Tunnels (reference baseline, 25 MB HTTPS, `stripe: 3`, `FEC 10/3`)

| Route | RTT | Throughput |
| :--- | :---: | :---: |
| **Home IPv6 → JP VPS B** | `~351 ms` | **`5.83 MB/s`** (`4.29 s`) |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46 ms` | **`13.06 MB/s`** (`1.91 s`) |

---

## 5. Zero-Allocation Micro-Benchmarks (`1350B`, `x86_64`)

| Operation | Latency | Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + AVX2 Checksum) | **`48.56 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy parser + VLAN) | **`50.45 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (`1460B`, AVX2) | **`35.28 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSessionAES256vsAES128` (`aes-128-gcm` / `aes-256-gcm`, VAES+VPCLMULQDQ) | **`425.9 / 486.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs std CGO `23.68 ns/op`) | **`3.222 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd_GFNI` (`1350B`) | **`27.87 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Kernels/MulAdd1to2_Native` (dual-output) | **`39.31 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkGF256Cauchy28` (`Cauchy4_GFNI` / `Cauchy4_AVX2`, 1-to-4 fused Cauchy) | **`1,582 / 2,751 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStreamFECDecodeZeroLossRepair` (metadata fast-path) | **`22.98 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_70pct_AVX2` (fused Cauchy) | **`431.2 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFECCompare/Encode_Stream_95pct_AVX2` (fused Cauchy) | **`545.0 ns/op`** | `0 B/op`, `0 allocs/op` |
