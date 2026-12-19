# Benchmarks (`kcp-over-tcp` vs Direct TCP+TLS)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All benchmarks below measure **pure single-thread (`1-stream`)** HTTPS downloads comparing `kcp-over-tcp` (TLS 1.3 camouflage, `aes-128-gcm`, `FEC 10/3` + `auto_fec: true`, `mode: brutal` + `auto_tune: true`) against **Direct TCP+TLS**.

---

## Controlled `netns` Benchmarks (Single-Thread, Server `1 vCPU`)

Measured on an `x86_64` host (`veth` + `tc netem`, server pinned to **`GOMAXPROCS=1`**):

| Scenario (`1-stream`, Server `1 vCPU`) | Direct TCP+TLS | `kcp-over-tcp` `fastcgo` (`aes-128-gcm`) | `kcp-over-tcp` `static` (`aes-128-gcm`) |
| :--- | ---: | ---: | ---: |
| **40ms RTT, 0% loss, `1000M`** (`stripe: 3`, 12s) | `86.85 MB/s` | **`121.53 MB/s`** (`1.4×`)<br>CPU `47.5%` (`24.5u/23.0s`), RSS `73.5M / 91.9M` | **`93.49 MB/s`** (`1.1×`)<br>CPU `26.5%` (`13.9u/12.6s`), RSS `57.9M / 76.2M` |
| **40ms RTT, 10% loss, `600M`** (`stripe: 3`, 12s) | `0.10 MB/s` | **`73.13 MB/s`** (**`731×`**)<br>CPU `33.4%` (`18.0u/15.4s`), FEC rec `27,063` | — |
| **160ms RTT, 15% bidir loss, `600M`** (`stripe: 3`, 12s) | `0.01 MB/s` | **`24.96 MB/s`** (**`2,496×`**)<br>CPU `14.4%` (`9.1u/5.2s`), FEC rec `15,433` | — |
| **180ms RTT, 0% loss, `600M→1000M`** (`256 MiB`, `stripe: 1`) | `17.45 MB/s` | **`33.87 MB/s`** (**`1.9×`**)<br>CPU `10.0%` (`5.2u/4.7s`, `7.93s`) | — |

> **Production `PACKET_QDISC_BYPASS` peak (`veth` without `tc`, `GOMAXPROCS=1`, `aes-128-gcm`)**: sustained **`124.94 MB/s` (`1.00 Gbps` goodput)** on 1 single core at `56.0%` CPU (`usr 21.0%`, `sys 35.0%`), `0` lost packets, `0` reconnects.

---

## Live WAN Benchmarks (`1-stream` HTTPS)

### 1. IPv4 Tunnels Across 7 Production VPSes (32 MiB HTTPS, `aes-128-gcm`)

| Anonymized Node (`1-stream`, 32 MiB) | Direct TCP+TLS (CF / EU) | `kcp-over-tcp` Cloudflare 32 MiB | `kcp-over-tcp` EU Origin 32 MiB | Speedup vs Direct (CF / EU) |
| :--- | :---: | ---: | ---: | :---: |
| **US VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`28.72 MB/s`** (`1.17s`) | **`7.00 MB/s`** (`4.79s`) | **`22.1×`** / **`407×`** |
| **HK VPS C** (`200M`, 2 vCPU, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`17.36 MB/s`** (`1.93s`) | **`5.25 MB/s`** (`6.39s`) | **`13.4×`** / **`306×`** |
| **HK VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`15.65 MB/s`** (`2.14s`) | **`7.43 MB/s`** (`4.51s`) | **`12.1×`** / **`432×`** |
| **JP VPS B** (`1000M`, 2 vCPU, 10% loss, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`11.24 MB/s`** (`2.98s`) | **`7.11 MB/s`** (`4.72s`) | **`8.7×`** / **`414×`** |
| **JP VPS A** (`1000M`, 1 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`9.82 MB/s`** (`3.42s`) | **`3.45 MB/s`** (`9.72s`) | **`7.6×`** / **`201×`** |
| **HK VPS B** (`250M`, 2 vCPU, `stripe: 3`) | `1.30` / `0.02 MB/s` | **`8.03 MB/s`** (`4.18s`) | **`3.66 MB/s`** (`9.17s`) | **`6.2×`** / **`213×`** |
| **US VPS B** (`200M`, 1 vCPU, `static`, `stripe: 1`) | `1.30` / `0.02 MB/s` | **`6.78 MB/s`** (`4.95s`) | **`6.24 MB/s`** (`5.38s`) | **`5.2×`** / **`363×`** |

- **7-Endpoint Linux Gateway Footprint** (14 active VLESS/HTTP listeners sharing one `RawLink` + `ClientMux`): **`100.9 MiB` resident RSS**.

### 2. Native IPv6 Tunnels (25 MB HTTPS, `aes-128-gcm`, `stripe: 3`, `FEC 10/3`)

| IPv6 Route (`1-stream`, 25 MB) | Link RTT | `kcp-over-tcp` (IPv6 Tunnel) | Notes |
| :--- | :---: | ---: | :--- |
| **Home Broadband IPv6 → JP VPS B** | `~351ms` | **`5.83 MB/s`** (`4.29s`) | Auto Netlink NDP (`fe80::1`), IPv4 & IPv6 exit verified |
| **JP VPS B IPv6 → HK VPS B IPv6** | `~46ms` | **`13.06 MB/s`** (`1.91s`) | Auto Netlink NDP on-link gw, `ip6tables` auto-firewall |

---

## Zero-Allocation Micro-Benchmarks (1350B Payload, `x86_64`)

| Operation | Latency | Memory / Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + 64-bit Checksum) | **`114.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | **`112.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (1460B) | **`103.4 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSession` (`aes-128-gcm` In-Place) | **`469.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs Standard CGO `25.80 ns/op`) | **`3.17 ns/op`** (`8.1×` faster) | `0 B/op`, `0 allocs/op` |
