# Benchmarks (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

## Controlled `netns` A/B Comparison (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS, Single-Thread)

Measured back-to-back on the exact same `x86_64` host (`veth` + `tc netem`, server pinned to **`GOMAXPROCS=1`**, `FEC 10/3` + `auto_fec: true`, `auto_tune: true`, TLS 1.3 camouflage, pure **`1-stream`** HTTPS downloads):

| Scenario (`1-stream`, Server `1 vCPU`) | Direct TCP+TLS | `v1.3.2` `fastcgo` (`aes-256`) | `v1.4.0` `fastcgo` (`aes-256`) | `v1.4.0` `fastcgo` (`aes-128`) | `v1.4.0` `static` (`aes-128`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **40ms RTT, 0% loss, `1000M`** (`stripe: 3`, 12s) | `86.85 MB/s` | `70.61 MB/s`<br>CPU `42.6%` (`24.4u/18.2s`)<br>RSS `89.5M / 132.5M` | **`107.84 MB/s`** (`+52.7%`)<br>CPU `45.9%` (`23.6u/22.2s`)<br>RSS `95.7M / 110.5M` | **`121.53 MB/s`** (`+72.1%`)<br>CPU `47.5%` (`24.5u/23.0s`)<br>RSS **`73.5M / 91.9M`** | **`93.49 MB/s`** (`+32.4%`)<br>CPU **`26.5%`** (`13.9u/12.6s`)<br>RSS **`57.9M / 76.2M`** |
| **40ms RTT, 10% loss, `600M`** (`stripe: 3`, 12s) | `0.10 MB/s` | `68.18 MB/s`<br>CPU `60.7%` (`40.5u/20.2s`)<br>FEC rec `27,001` | **`69.41 MB/s`** (`+1.8%`)<br>CPU **`34.2%`** (`18.6u/15.6s`, **`-44%`**)<br>FEC rec `27,177` | **`73.13 MB/s`** (`+7.3%`)<br>CPU **`33.4%`** (`18.0u/15.4s`, **`-45%`**)<br>FEC rec `27,063` | — |
| **160ms RTT, 15% bidir loss, `600M`** (`stripe: 3`, 12s) | `0.01 MB/s` | `20.04 MB/s`<br>CPU `31.0%` (`26.2u/4.7s`)<br>FEC rec `13,899` | — | **`24.96 MB/s`** (**`+24.5%`**)<br>CPU **`14.4%`** (`9.1u/5.2s`, **`-53.5%`**)<br>FEC rec **`15,433`** | — |
| **180ms RTT, 0% loss, `600M→1000M`** (`256 MiB`, `stripe: 1`) | `17.45 MB/s` | `29.32 MB/s` (`9.15s`)<br>CPU `42.0%` (`38.2u/3.7s`) | — | **`33.87 MB/s`** (`7.93s`, **`+15.5%`**)<br>CPU **`10.0%`** (`5.2u/4.7s`, **`-76.2%`**) | — |

> **Production `PACKET_QDISC_BYPASS` peak (`veth` without `tc`, `GOMAXPROCS=1`, `aes-128-gcm`)**: sustained **`124.94 MB/s` (`1.00 Gbps` goodput)** on 1 single core at `56.0%` CPU (`usr 21.0%`, `sys 35.0%`), `0` lost packets, `0` reconnects.

---

## Live Production WAN Benchmarks (`v1.4.0` vs `v1.3.2` vs Direct TCP+TLS, `1-stream`)

### 1. Single-Thread 32 MiB HTTPS Downloads Across 7 Live VPSes (`aes-128-gcm`, `FEC 10/3` + `auto_fec: true`)

| Anonymized Node (`1-stream`, 32 MiB) | Direct TCP+TLS (CF / EU) | `v1.4.0` Cloudflare 32 MiB | `v1.4.0` EU Origin 32 MiB | Speedup vs Direct (CF / EU) |
| :--- | :---: | ---: | ---: | :---: |
| **US VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`28.72 MB/s`** (`1.17s`) | **`7.00 MB/s`** (`4.79s`) | **`22.1×`** / **`407×`** |
| **HK VPS C** (`200M`, 2 vCPU, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`17.36 MB/s`** (`1.93s`) | **`5.25 MB/s`** (`6.39s`) | **`13.4×`** / **`306×`** |
| **HK VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`15.65 MB/s`** (`2.14s`) | **`7.43 MB/s`** (`4.51s`) | **`12.1×`** / **`432×`** |
| **JP VPS B** (`1000M`, 2 vCPU, 10% loss, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`11.24 MB/s`** (`2.98s`) | **`7.11 MB/s`** (`4.72s`) | **`8.7×`** / **`414×`** |
| **JP VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`9.82 MB/s`** (`3.42s`) | **`3.45 MB/s`** (`9.72s`) | **`7.6×`** / **`201×`** |
| **HK VPS B** (`250M`, 2 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`8.03 MB/s`** (`4.18s`) | **`3.66 MB/s`** (`9.17s`) | **`6.2×`** / **`213×`** |
| **US VPS B** (`200M`, 1 vCPU, `static`, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`6.78 MB/s`** (`4.95s`) | **`6.24 MB/s`** (`5.38s`) | **`5.2×`** / **`363×`** |

### 2. Real-World Server & Multi-Endpoint Gateway CPU / Memory Reduction (`v1.3.2` vs `v1.4.0`, 32 MiB Download)

| Host / Role | Metric | `v1.3.2` (`aes-256-gcm`) | `v1.4.0` (`aes-128-gcm`) | Reduction |
| :--- | :--- | :---: | :---: | :---: |
| **JP VPS B** (`2 vCPU`, 10% loss) | Peak Total CPU (`usr` / `sys`) | `79.9%` (`usr 72%` / `sys 32%`) | **`31.9%`** (`usr 20.0%` / `sys 16.0%`, avg `24.7%`) | **Total `-60%`**, **`usr -72%`** |
| **JP VPS B** (`2 vCPU`, 10% loss) | Resident / Peak RSS | `80.0 / 86.3 MiB` | **`67.9 / 67.9 MiB`** (`fec_rec=1205`) | **Peak RSS `-21%`** |
| **HK VPS A** (`1 vCPU` EPYC) | Speed / Peak Total CPU | `8.23 MB/s` / `51.9%` (`usr 44%`) | **`9.11 MB/s`** / **`35.9%`** (avg `21.7%`, `usr 7.1%`) | **Peak CPU `-31%`**, **`+11%` speed** |
| **7-Endpoint Linux Gateway** (1 GiB RAM) | Resident RSS (7 nodes online) | `304.4 MiB` (7 AF_PACKET rings) | **`100.9 MiB`** (1 shared ring, 14 ports) | **RAM `-67%` (`-203 MiB`)** |

---

## Historical Single-Thread (`1-Stream`) Evening-Peak WAN Benchmarks (`v1.3.0` vs `v1.2.3` vs Direct TCP+TLS BBR)

All WAN tests below were executed during evening peak (`19:30–19:50` local time) from the same isolated client host across the exact same 6 VPSes (all with Linux BBR / BBRv3 enabled), measuring **pure single-thread (`1-stream`)** 50 MiB HTTPS downloads with TLS 1.3 REALITY-style camouflage, `FEC 10/3` + `auto_fec: true`, `mode: brutal`, shared per-IP pacing, and bandwidth auto-negotiation (`v1.2.3`: `4096` window, `32 KiB` stripe; `v1.3.0`: `8192` window for `≥600M`, `64 KiB` stripe + MPTCP-style HoL reinjection, shared client Brutal pacer, multi-core RX decryption, lock-free `fastcgo` TX):

| Anonymized Node (Port / Link) | RTT / Evening Loss | Direct TCP+TLS (BBR) | `kcp-over-tcp v1.2.3` | `kcp-over-tcp v1.3.0` | `v1.3.0` vs Direct / `v1.2.3` |
| :--- | :---: | ---: | ---: | ---: | :---: |
| **US VPS A** (`1000M`, BBRv3, `stripe: 3`) | `178–181ms` / `0.0%` | `9.79 MB/s` (peak `10.32`) | `25.65 MB/s` (peak `27.53`) | **`23.17 MB/s`** (peak `24.53`) | **`2.4×`** Direct (`-9.7%` vs `v1.2.3`*) |
| **JP VPS A** (`1000M`, BBRv3, `stripe: 3`) | `162–197ms` / `13.3–40.0%` | `0.17 MB/s` (peak `0.17`) | `11.62 MB/s` (peak `13.87`) | **`13.29 MB/s`** (peak **`14.60`**) | **`79.3×`** Direct (**`+14.4%`**) |
| **JP VPS B** (`1000M`, BBRv3, `stripe: 3`) | `80–83ms` / `20.0%` | `0.23 MB/s` (peak `0.25`) | `10.67 MB/s` (peak `10.94`) | **`10.45 MB/s`** (peak `10.65`) | **`45.9×`** Direct (`-2.1%`) |
| **HK VPS A** (`312M` Up, BBR, `stripe: 3`) | `36–41ms` / TCP QoS | `0.06 MB/s` (peak `0.07`) | `5.62 MB/s` (peak `8.01`) | **`12.53 MB/s`** (peak **`12.64`**) | **`203.8×`** Direct (**`+123.0%`**) |
| **HK VPS B** (`287M` Up, BBR, `stripe: 3`) | `24–33ms` / TCP QoS | `0.19 MB/s` (peak `0.31`) | `9.48 MB/s` (peak `9.61`) | **`6.87 MB/s`** (peak `7.25`) | **`36.8×`** Direct (`-27.5%`*) |
| **HK VPS C** (`200M`, BBR, `stripe: 1`) | `39–48ms` / `6.7–26.7%` | `0.37 MB/s` (peak `0.65`) | `12.12 MB/s` (peak `12.83`) | **`13.80 MB/s`** (peak **`14.27`**) | **`36.9×`** Direct (**`+13.9%`**) |

> \*Note: `v1.2.3` and `v1.3.0` WAN measurements were captured on separate evenings (`19:50` vs `19:33`), so individual ISP peering fluctuations affect WAN numbers. See the controlled same-host `netns` A/B section below for apples-to-apples comparisons.

### Adaptive FEC (`kcp.auto_fec`) Live Wire-Overhead Observations
- On **US VPS A** (`0%` base loss, `31.33 MB/s` peak single-thread): actual wire packet ratio dropped to **`1.04×`** (vs static `1.30×`), automatically saving **~20%** wire packets and metered traffic with zero throughput loss.
- On heavy evening-peak links (**JP VPS A / HK VPS B / HK VPS C**, `20%–40%` loss): automatically stayed at full Reed-Solomon parity protection, recovering tens of thousands of lost packets in real time with `0` reconnects.

---

## Controlled `netns` A/B Comparison (`v1.3.0` vs `v1.2.3`, Single-Thread)

Measured back-to-back on the exact same `x86_64` host (`tc netem`, `stripe_conns: 3`, `FEC 10/3`, `auto_fec: false`, TLS 1.3 + `aes-256-gcm`, `1-stream` SOCKS5 HTTPS):

| Scenario (`netns`, `x86_64`) | Binary Variant | `v1.2.3` (Avg / Peak) | `v1.3.0` (Avg / Peak) | `v1.3.0` Delta |
| :--- | :--- | :---: | :---: | :---: |
| **20ms RTT, 0% loss, `2000M` Brutal** (`128 MiB`) | `fastcgo` (lock-free TX) | `67.84` / `72.83 MB/s` | **`71.89` / `80.54 MB/s`** | **`+6.0%`** avg (**`+10.6%`** peak) |
| **20ms RTT, 0% loss, `2000M` Brutal** (`128 MiB`) | `static` (`TPACKET_V3`) | `77.49` / `81.97 MB/s` | `62.33` / `62.55 MB/s` | `-19.6%` (`1ms` ring block retire) |
| **80ms RTT, 15% bidirectional loss, `500M` Brutal** (`64 MiB`) | `fastcgo` (lock-free TX) | `27.09` / `32.13 MB/s` | **`34.68` / `38.38 MB/s`** | **`+28.0%`** avg (**`+19.5%`** peak) |
| **80ms RTT, 15% bidirectional loss, `500M` Brutal** (`64 MiB`) | `static` (`TPACKET_V3`) | `27.82` / `39.96 MB/s` | `23.45` / `29.71 MB/s` | `-15.7%` |
| **160ms RTT, 15% bidirectional loss, `600M` Brutal** (`64 MiB`) | `static` (`TPACKET_V3`, `8192` wnd) | `19.95` / `21.28 MB/s` | **`22.83` / `24.25 MB/s`** | **`+14.4%`** avg (**`+14.0%`** peak) |
| **160ms RTT, 15% bidirectional loss, `600M` Brutal** (`64 MiB`) | `fastcgo` (`8192` wnd + reinject) | `16.95` / `17.58 MB/s` | **`18.39` / `18.74 MB/s`** | **`+8.5%`** avg (**`+6.6%`** peak) |

---

## `fastcgo + libpcap` vs Pure-Go `AF_PACKET` (`v1.2.3` Baseline, `netns`, Single-Thread)

Measured with `mode: brutal`, `4096` window, TLS 1.3 + `aes-256-gcm` on `x86_64`:

| Scenario (`netns`, `x86_64`) | `fastcgo + libpcap` | Pure-Go `AF_PACKET` | Notes |
| :--- | :---: | :---: | :--- |
| **Max Throughput** (0% loss, 0ms RTT, no FEC, 256 MiB) | `178.58 MB/s` (RSS `40.0 MB`) | **`189.66 MB/s`** (RSS **`29.0 MB`**) | Pure-Go **`-27.5%`** RAM |
| **Encrypted + FEC 10/3** (0% loss, 20ms RTT, 128 MiB) | **`140.48 MB/s`** (peak **`153.93 MB/s`**, RSS `44.2 MB`) | `119.19 MB/s` (RSS **`35.0 MB`**) | `fastcgo` **`+17.9%`** throughput; Pure-Go **`-20.8%`** RAM |
| **High-Loss Single-Thread** (20% bidirectional loss, 150ms RTT, `stripe_conns: 3`, 32 MiB) | **`10.35 MB/s`** (RSS `74.8 MB`) | `9.94 MB/s` (warm **`11.52 MB/s`**, RSS **`59.8 MB`**) | Pure-Go **`-20.1%`** RAM |

---

## Micro-Benchmarks (`v1.4.0` vs `v1.3.0` vs `v1.2.3`, 1350B Payload, `x86_64`)

| Operation | `v1.2.3` Latency | `v1.3.0` Latency | `v1.4.0` Latency | Memory / Allocs |
| :--- | :---: | :---: | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IPv4+TCP + 64-bit Checksum) | `404.0 ns/op` | `334.7 ns/op` | **`114.6 ns/op`** (**`2.9×` faster**) | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | `349.6 ns/op` | `333.9 ns/op` | **`112.6 ns/op`** (**`3.0×` faster**) | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksumRef` → **`BenchmarkTCPChecksum64`** (1460B) | `343.5 ns/op` | `343.5 ns/op` | **`103.4 ns/op`** (**`3.3×` faster**) | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSession` (`aes-256-gcm` → **`aes-128-gcm`** In-Place) | `607.6 ns/op` | `604.6 ns/op` | `564.2` → **`469.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` vs **`BenchmarkFastCGO`** | `24.06` → `3.16 ns/op` | `23.66` → `3.22 ns/op` | `25.80` → **`3.17 ns/op`** | `0 B/op`, `0 allocs/op` (**8.1× faster**) |
