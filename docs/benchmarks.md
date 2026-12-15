# Benchmarks (`v1.2.3`)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

## Single-Thread (`1-Stream`) Real-World Evening-Peak WAN Benchmarks (`v1.2.3` vs Direct TCP+TLS BBR)

All WAN tests below were executed back-to-back during evening peak (`19:50` local time) from the same isolated client host across the exact same 6 VPSes (all with Linux BBR / BBRv3 enabled), measuring **pure single-thread (`1-stream`)** 50 MiB HTTPS downloads (`v1.2.3` with TLS 1.3 REALITY-style camouflage, `FEC 10/3` + `auto_fec: true`, `4096` window, `mode: brutal`, per-IP shared bucket + bandwidth auto-negotiation + overload self-protection):

| Anonymized Node (Port / Link) | RTT / Evening Loss | Direct TCP+TLS (BBR) | `kcp-over-tcp v1.2.3` | Single-Thread Speedup |
| :--- | :---: | ---: | ---: | ---: |
| **US VPS A** (`1000M`, BBRv3, `stripe: 3`) | `~181ms` / `0.0%` | `9.82 MB/s` (peak `10.16 MB/s`) | **`25.65 MB/s`** (peak **`27.53 MB/s`**) | **`2.6×`** |
| **JP VPS A** (`1000M`, BBRv3, `stripe: 3`) | `~197ms` / `40.0%` | `0.07 MB/s` (peak `0.10 MB/s`) | **`11.62 MB/s`** (peak **`13.87 MB/s`**) | **`168.5×`** |
| **JP VPS B** (`1000M`, BBRv3, `stripe: 3`) | `~83ms` / `20.0%` | `0.17 MB/s` (peak `0.21 MB/s`) | **`10.67 MB/s`** (peak **`10.94 MB/s`**) | **`62.0×`** |
| **HK VPS A** (`312M` Up, BBR, `stripe: 3`) | `~41ms` / TCP QoS | `0.06 MB/s` (peak `0.08 MB/s`) | **`5.62 MB/s`** (peak **`8.01 MB/s`**) | **`94.0×`** |
| **HK VPS B** (`287M` Up, BBR, `stripe: 3`) | `~33ms` / TCP QoS | `0.28 MB/s` (peak `0.41 MB/s`) | **`9.48 MB/s`** (peak **`9.61 MB/s`**) | **`34.0×`** |
| **HK VPS C** (`200M`, BBR, `stripe: 1`) | `~39ms` / `26.7%` | `0.19 MB/s` (peak `0.24 MB/s`) | **`12.12 MB/s`** (peak **`12.83 MB/s`**) | **`65.5×`** |

### Adaptive FEC (`kcp.auto_fec`) Live Wire-Overhead Observations
- On **US VPS A** (`0%` base loss, `31.33 MB/s` peak single-thread): actual wire packet ratio dropped to **`1.04×`** (vs static `1.30×`), automatically saving **~20%** wire packets and metered traffic with zero throughput loss.
- On heavy evening-peak links (**JP VPS A / HK VPS B / HK VPS C**, `20%–40%` loss): automatically stayed at full Reed-Solomon parity protection, recovering tens of thousands of lost packets in real time with `0` reconnects.

---

## `fastcgo + libpcap` vs Pure-Go `AF_PACKET` (`netns`, Single-Thread)

Measured with `mode: brutal`, `4096` window, TLS 1.3 + `aes-256-gcm` on `x86_64`:

| Scenario (`netns`, `x86_64`) | `fastcgo + libpcap` | Pure-Go `AF_PACKET` | Notes |
| :--- | :---: | :---: | :--- |
| **Max Throughput** (0% loss, 0ms RTT, no FEC, 256 MiB) | `178.58 MB/s` (RSS `40.0 MB`) | **`189.66 MB/s`** (RSS **`29.0 MB`**) | Pure-Go **`-27.5%`** RAM |
| **Encrypted + FEC 10/3** (0% loss, 20ms RTT, 128 MiB) | **`140.48 MB/s`** (peak **`153.93 MB/s`**, RSS `44.2 MB`) | `119.19 MB/s` (RSS **`35.0 MB`**) | `fastcgo` **`+17.9%`** throughput; Pure-Go **`-20.8%`** RAM |
| **High-Loss Single-Thread** (20% bidirectional loss, 150ms RTT, `stripe_conns: 3`, 32 MiB) | **`10.35 MB/s`** (RSS `74.8 MB`) | `9.94 MB/s` (warm **`11.52 MB/s`**, RSS **`59.8 MB`**) | Pure-Go **`-20.1%`** RAM |

---

## Micro-Benchmarks (`v1.2.3`, 1350B Payload, `x86_64`)

| Operation | Latency | Memory / Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IPv4+TCP + Checksums) | `404.0 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | `349.6 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSealOpenAESGCM` (TLS 1.3 Record + AES-HP + AEAD) | `607.6 ns/op` | `0 B/op`, `0 allocs/op` |
| `BenchmarkStandardCGO` vs **`BenchmarkFastCGO`** | `24.06 ns/op` → **`3.16 ns/op`** | `0 B/op`, `0 allocs/op` (**7.6× faster**) |
