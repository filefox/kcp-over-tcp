# Benchmarks (`v1.3.0` vs `v1.2.3`)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

## Single-Thread (`1-Stream`) Real-World Evening-Peak WAN Benchmarks (`v1.3.0` vs `v1.2.3` vs Direct TCP+TLS BBR)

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

## Micro-Benchmarks (`v1.3.0` vs `v1.2.3`, 1350B Payload, `x86_64`)

| Operation | `v1.2.3` Latency | `v1.3.0` Latency | Memory / Allocs |
| :--- | :---: | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IPv4+TCP + Checksums) | `404.0 ns/op` | **`334.7 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | `349.6 ns/op` | **`333.9 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkSealOpenAESGCM` (AES-HP + AEAD) | — | **`581.1 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSealOpenAESGCM` (TLS 1.3 Record + AES-HP + AEAD) | `607.6 ns/op` | **`604.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` vs **`BenchmarkFastCGO`** | `24.06` → `3.16 ns/op` | `23.66` → **`3.220 ns/op`** | `0 B/op`, `0 allocs/op` (**7.3× faster**) |
