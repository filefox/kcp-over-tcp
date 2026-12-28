# Benchmarks

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All results below are **single-thread (`1-stream`)** HTTP/HTTPS transfers (`x86_64` Debian 13, Linux `6.12`, `Intel Core i7-1280P`, `performance` governor with Turbo Boost enabled, `aes-128-gcm`, post-quantum hybrid **X25519MLKEM768** TLS 1.3 camouflage + `v2` record envelope, `mtu=1350`, `mode: brutal`, `auto_fec: true`, `StreamFEC` enabled, `stripe_conns: auto` unless noted). Controlled `netns` and micro-benchmarks (Sections 1–3, 5) are from **`v2.0.3`** (with `v2.0.5` multipath skewed-port and abrupt-cancel `netns` validation in Section 3); Live WAN benchmarks (Section 4) are from **`v2.0.5`**. Controlled `netns` tests use a 3-hop `client ↔ router ↔ server` topology with `tc netem` on both router egress interfaces.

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

### Multipath Skewed-Port Hunting & Abrupt-Cancel Wire Efficiency (`v2.0.5`, `netns`)

| Controlled Scenario (`1-stream`) | Configuration | Sustained Throughput | Wire Cost / Leak | `64 KiB` Median |
| :--- | :--- | :---: | :---: | :---: |
| **Symmetric `100M`, `120 ms`, `0%` loss** | `stripe_conns: auto` | **`86.0 Mbit/s`** | `×1.15` | `148.3 ms` |
| **Symmetric `100M`, `120 ms`, `10%` loss** | `stripe_conns: auto` | **`67.9 Mbit/s`** (T1) / `61.3 Mbit/s` (T2) | `×1.63` | **`133.1 ms`** |
| **Skewed Multi-Port** (`:443` `320 ms/12%/20M` vs `:40443` `100 ms/2%/100M`) | `stripe_conns: 4`, `server_ports: ["40443"]` | **`76.8 Mbit/s`** (auto-converged onto `:40443`) | **`×1.29`** | **`120.6 ms`** |
| **Abrupt Download Cancel** (`100M`, `120 ms`, `0%`, `curl --max-time 3`) | `stripe_conns: 4` (post-abort `3 s` server `tx_bytes`) | `25.63 MiB` delivered in `3 s` | **`0.76 MiB` post-abort** (~1 RTT in-flight) | — |

> Tip: Set `kcp.max_bandwidth_mbps` (and `max_down_bandwidth_mbps` / `max_up_bandwidth_mbps` on asymmetric home lines) to your real port ceiling; see [bandwidth-tuning.md](bandwidth-tuning.md).

---

## 4. Live WAN (`v2.0.5`, Afternoon `1-stream` HTTPS vs Direct TCP+TLS)

All 8 VPS nodes run `v2.0.5` on `:443` (`share_port: true` with Caddy) and `:40443` (`listen_ports: [40443]`, PQ `X25519MLKEM768` + `v2` envelope, `cipher: auto` negotiating `aes-128-gcm`, `StreamFEC` enabled, ECF/BLEST path-aware multipath scheduling, outlier-resistant multi-session `avgSRTT`, chronic outlier slot rotation, and abrupt-close zombie-stream abort). The 8-endpoint Linux gateway sets top-level `server_ports: ["40443"]`, `kcp.max_bandwidth_mbps: 1000`, and `kcp.max_up_bandwidth_mbps: 60` (matching the local ~50 Mbps asymmetric ISP uplink while preserving full 1000 Mbps downlink).

### Harsh Real-World WAN Scenarios (`v2.0.5`, `1-stream` vs Direct TCP+TLS)

Measured single-thread (`1-stream`) directly against unproxied Direct TCP+TLS over the exact same congested / lossy / asymmetric paths (using server-local loopback to isolate tunnel performance from third-party origin caps, alongside public Cloudflare Anycast `50 MiB` and nearby regional `1 GB` origins):

| Harsh WAN Scenario (Anonymized Node) | Route Condition | Direct TCP+TLS (`1-stream`) | `kcp-over-tcp v2.0.5` (`1-stream`) | Speedup vs Direct |
| :--- | :--- | :---: | :---: | :---: |
| **Size-Split Route — Sustained & Public Edge** (`HK VPS A`, `1000M`) | Small-pkt `27 ms` (CN2) / Large-pkt `184 ms` (NTT) + `~4.5%` raw loss | `0.08–0.13 MiB/s` (loopback) / `12.54 MiB/s` (`CF 50M`) | **`85.09–88.24 MiB/s`** (`714–740 Mbps` loopback, `×1.28–1.30`) / **`41.02 MiB/s`** (`CF 50M`) / **`30.90 MiB/s`** (`Tokyo 1G`) | **`655×–1,103×`** (loopback) / **`4.9×`** (`1G`) |
| **Congested Port-443 ECMP Multi-Port Hunt** (`JP VPS A`, `1000M`) | `271–493 ms` afternoon congestion, `10%` ping loss & `:443` ECMP skew (`server_ports: ["40443"]`) | `6.27 MiB/s` (`Tokyo 1G`) / `12.54 MiB/s` (`CF 50M`) | **`30.47 MiB/s`** (`255.6 Mbps` loopback, `×1.27`) / **`18.99 MiB/s`** (`CF 50M`) / **`20.96 MiB/s`** (`Tokyo 1G`) | **`3.3×`** (`Tokyo 1G`) |
| **High-BDP Regional Pipe** (`JP VPS B`, `5000M`) | `134.9 ms` RTT, `10%` ICMP ping loss (`Tokyo 1G` / `CF 50M`) | `6.27 MiB/s` (`Tokyo 1G`) / `12.54 MiB/s` (`CF 50M`) | **`43.88 MiB/s`** (`Tokyo 1G`) / **`39.64 MiB/s`** (`CF 50M`) | **`7.0×`** (`1G`) / **`3.2×`** (`CF`) |
| **Lossy Cross-Border Path** (`JP VPS C`, `1000M`) | `229.4 ms` RTT, `10%` ICMP ping loss | `6.27 MiB/s` (`Tokyo 1G`) / `12.54 MiB/s` (`CF 50M`) | **`16.28 MiB/s`** (`Tokyo 1G`) / **`25.25 MiB/s`** (`CF 50M`) | **`2.6×`** (`1G`) / **`2.0×`** (`CF`) |
| **Long-Fat Trans-Pacific Pipe** (`US VPS A`, `1000M`) | `167.7 ms` RTT (`US-West 1G` / `CF 50M`) | `12.54 MiB/s` (`CF 50M`) / `20.24 MiB/s` (`US-West 1G`) | **`45.37 MiB/s`** (`CF 50M`, `380.6 Mbps`) / **`23.85–26.66 MiB/s`** (`US-West 1G`) | **`3.6×`** (`CF`) / **`1.3×`** (`1G`) |
| **Static Zero-CGO Trans-Pacific Pipe** (`US VPS B`, `200M`, `static`) | `171.0 ms` RTT (`US-West 1G` / `CF 50M`) | `0.36 MiB/s` (`US-West 1G`, afternoon) | **`7.42–8.15 MiB/s`** (`US-West 1G`) / **`8.25–8.93 MiB/s`** (`CF 50M`) | **`20.6×–22.6×`** (`1G`) |

### All 8 IPv4 Nodes Panorama (`18:05` Late-Afternoon Snapshot, Live Route Ping + `CF 50 MiB` + Nearby `1 GB` + `10× 64 KiB`)

**Direct TCP+TLS baseline (no proxy, `1-stream`, `18:05` local time)**:
- `CF 50 MiB` (Anycast): **`12.54 MiB/s`**
- Nearby regional `1 GB (20 s)`: **`6.27 MiB/s`** (Tokyo) / **`20.24 MiB/s`** (US-West)
- `10× 64 KiB` CF (`n=10/10`): **`1,063.5 ms` avg / `814.5 ms` med / `2,833.5 ms` max**

| Anonymized Node | Live Ping (RTT / Loss) | `CF 50 MiB` T1 / T2 (vs Direct `12.54`) | Nearby `1 GB (20 s)` Avg | `64 KiB` Avg / Med / Max (vs Direct `814.5`) | Gateway CPU (Turbo) | Gateway RSS |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **JP VPS B** (`5000M`, `fastcgo`, Tokyo) | `134.9 ms / 10%` | **`39.64`** `/ 38.36 MiB/s` (**`3.2×`**) | **`43.88 MiB/s`** (**`7.0×`** vs `6.27`) | `309.1 /` **`310.8`** `/ 320.2 ms` | `17.0%` | `125.6 MiB` |
| **HK VPS A** (`1000M`, `fastcgo`, HKG/TYO) | `26.7 ms / 0%`\* | `15.98 /` **`41.02 MiB/s`** (**`3.3×`**) | **`30.90 MiB/s`** (**`4.9×`** vs `6.27`) | `448.4 /` **`450.1`** `/ 466.9 ms` | `11.7%` | `156.3 MiB` |
| **US VPS A** (`1000M`, `fastcgo`, US-West) | `167.7 ms / 0%` | **`45.37`** `/ 41.32 MiB/s` (**`3.6×`**)\*\* | **`23.85 MiB/s`** (**`1.2×`** vs `20.24`) | `434.1 /` **`416.3`** `/ 591.3 ms` | `9.7%` | `174.0 MiB` |
| **JP VPS C** (`1000M`, `fastcgo`, Tokyo) | `229.4 ms / 10%` | `21.33 /` **`25.25 MiB/s`** (**`2.0×`**) | **`16.28 MiB/s`** (**`2.6×`** vs `6.27`) | `384.7 /` **`362.3`** `/ 582.7 ms` | `7.9%` | `189.7 MiB` |
| **JP VPS A** (`1000M`, `fastcgo`, Tokyo) | `270.9 ms / 10%` | `16.59 /` **`18.99 MiB/s`** (**`1.5×`**) | **`20.96 MiB/s`** (**`3.3×`** vs `6.27`) | `503.1 /` **`447.2`** `/ 818.9 ms` | `9.1%` | `181.0 MiB` |
| **HK VPS C** (`200M`, `fastcgo`, HKG/TYO) | `38.5 ms / 0%`\*\*\* | `16.92 /` **`19.23 MiB/s`** (**`1.5×`**, ~96% cap) | **`19.08 MiB/s`** (**`3.0×`** vs `6.27`) | `126.4 /` **`124.1`** `/ 146.4 ms` | `9.1%` | `181.3 MiB` |
| **US VPS B** (`200M`, `static`, US-West) | `171.0 ms / 0%` | **`8.25`** `/ 7.38 MiB/s`\*\* | **`7.42–8.13 MiB/s`** | `490.1 /` **`419.9`** `/ 765.2 ms` | `6.3%` | `184.0 MiB` |
| **HK VPS B** (`300M`, `fastcgo`, HKG/TYO) | `31.4 ms / 0%`\*\*\*\* | `2.16 /` **`2.83 MiB/s`** | **`3.30 MiB/s`** | `613.8 /` **`496.1`** `/ 1,162.2 ms` | `4.2%` | `160.1 MiB` |

*\* `HK VPS A` runs on a size-split route: ICMP/SYN takes a `26.7 ms` CN2 path while bulk TCP data takes a `184 ms` NTT path with `~4.5%` raw loss (`CF 50 MiB` hits local HKG edge at `41.02 MiB/s`, `Tokyo 1 GB` reaches `30.90 MiB/s`, and server loopback reaches `85.1–88.2 MiB/s` = `714–740 Mbps`).*
*\*\* On `US VPS A` and `US VPS B`, the `CF 50 MiB` numbers reflect the steady-state re-run immediately following initial pool slot warm-up (`US VPS A` `45.37 / 41.32 MiB/s`; `US VPS B` `8.25 / 7.38 MiB/s`, `US-West 1 GB` `7.42–8.13 MiB/s`).*
*\*\*\* `HK VPS C` (`200M` hard cap) is shown from the `17:47` pre-evening-congestion `v2.0.5` sweep (`eth0` NIC egress verified strictly `<= 197.18 Mbps` including `30% -> 5%` FEC parity and headers); after `18:10`, the cloud/ISP route throttled all bulk TCP on this VPS (including direct SSH).*
*\*\*\*\* `HK VPS B` ICMP ping is clean (`31.4 ms / 0%`), while its cross-border TCP path suffered extreme evening random TCP packet loss.*
*Final 8-endpoint Linux gateway RSS (16 VLESS/HTTP listeners + 16 multi-port BPF targets sharing one `RawLink` + `ClientMux`): **`162.9 MiB`**. Every single node beat Direct TCP+TLS on `64 KiB` median latency (`124.1–496.1 ms` vs Direct `814.5 ms`, **`1.6×–6.6×`** faster).*

### Asymmetric Home-Fiber Upload & Concurrent Loaded Latency (`v2.0.5`, `JP VPS B`, ~50M ISP Uplink)

| Metric | Direct TCP+TLS (No Proxy) | `v2.0.5` (`max_up: 60`, Bidirectional Express Lane) |
| :--- | :---: | :---: |
| **`20 MiB` Single-Stream HTTPS Upload** | `5.10 MB/s` (`~40.8 Mbps`) | **`5.10–5.15 MB/s`** (`~40.8–41.2 Mbps`, **`101%`** of Direct) |
| **Concurrent `generate_204` Latency During Full Upload (`n=10`)** | — | **`472.6 ms` med / `594.0 ms` max** (`min 278.6 ms`, `10/10` OK) |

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
