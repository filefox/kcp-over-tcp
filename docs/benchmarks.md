# Benchmarks (`kcp-over-tcp` Performance Baselines & Version History)

**English** | [简体中文](benchmarks.zh-CN.md) | [← Back to README](../README.md)

---

All tests below measure **pure single-thread (`1-stream`)** HTTP downloads in reproducible Linux 3-namespace (`client ↔ router ↔ server`) `veth` + `tc netem` topologies on `x86_64`, covering **constrained `100 Mbit/s` loss sweeps (`0%–40%`)**, **unlimited peak bandwidth with CPU/RAM profiling**, and **bandwidth scaling verification (`20M–500M`)** across `kcp-over-tcp` revisions.

## Testbed & Tested Revisions

- **Host**: `x86_64` Debian 13 (Linux `6.12.121`), `Intel Core i7-1280P` (`8` vCPU visible), `7.8 GiB` RAM, `32 MiB` socket buffers, `netem limit 20000`.
- **Topology**: 3 namespaces (`client` ↔ `router` ↔ `server`); `tc netem` runs on **both** router egress interfaces so `PACKET_QDISC_BYPASS` on `AF_PACKET` sockets never bypasses delay, loss, or rate limits.
- **Metrics**:
  - **Bulk throughput (`Mbit/s`)**: single HTTP/1.1 download cut off after `15 s` (`12 s` for peak & bandwidth-scaling suites) from a zero-disk Go origin server.
  - **Wire cost (`×N`)**: total bytes transmitted on the server's `veth` interface (`tx_bytes`, including packets dropped downstream, headers, TLS, FEC, and retransmissions) divided by delivered HTTP payload bytes.
  - **`64 kB` latency (`ms`)**: median of 5 sequential `64 kB` HTTP responses (timeout cap `15 s`).
  - **CPU / RSS**: server / client process CPU (`%` of 1 core during the bulk download) and resident memory (`VmRSS` in `MiB`).
- **Tested `kcp-over-tcp` Revisions** (all TLS 1.3 camouflage, `aes-128-gcm`, `mtu=1350`, `mode: brutal`, `auto_fec: true`, cold-start `fec_memory_path: "none"`, `fastcgo` unless noted `static`):
  - `v1.4.1`: goodput-paced Brutal + `10/3` dynamic FEC (`0%–60%`), fixed `stripe_conns: 1` or `3`.
  - `v1.4.1-hybrid` (pre-Plan A): wire-rate pacing + Hybrid BBR/Brutal + `stripe_conns: auto` (`1..3` adaptive pipes) + `fastAckMaxStep` + sender-queue backpressure.
  - `Current` (`v1.5.0`, Plan A): extended `K=40` Reed-Solomon (`0% ↔ 40/10..40/38`, up to `95%` parity, `96%` binomial confidence), `2 ms` shortened-RS tail-closing FEC (`0xf4`) + pure-ACK `0x03f1` bypass, BBR-style Startup/Drain/ProbeBW with `phaseFate` loss separation, `100 ms` OOB pre-FEC raw-loss feedback, Careful Resume (`ctrlOpResume`), `2× SRTT` RTO headroom, and `1 ms` TPACKET_V3 libpcap batching.

---

## 1. Constrained `100 Mbit/s` Loss Sweep (`120 ms` RTT, `0%–40%` Loss)

Symmetric `60 ms` delay each way (`120 ms` RTT), `100 Mbit/s` cap each way, random loss `0%–40%` each way, `15 s` download. Throughput cells show **`Mbit/s` ×wire-cost (`64 kB` median)**.

`Hybrid` and `Current` run out-of-the-box with `stripe_conns: auto`, `auto_tune: true`, and `auto_fec: true`: `bw=100` sets `bandwidth_mbps: 100`, while `def250` keeps the default `bandwidth_mbps: 250` (`0%` & `10%` spot-check).

| Loss (each way) | `v1.4.1` (`s1`, `bw=100`) | `Hybrid` (`auto`, `bw=100`) | `Current` (`auto`, `bw=100`) | `Current` (`auto`, `def250`) | `Current` CPU (`srv / cli`) | `Current` RSS (`srv / cli`) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | `45.4` ×2.34 (129ms) | `81.3` ×1.11 (194ms) | **`85.7` ×1.11 (142ms)** | `81.7` ×1.11 (267ms) | `6.5 / 4.5%` | `45.5 / 52.2M` |
| **1%** | `48.3` ×2.35 (129ms) | `76.2` ×1.25 (149ms) | **`81.5` ×1.16 (173ms)** | — | `7.1 / 4.6%` | `44.9 / 53.3M` |
| **5%** | `47.9` ×2.31 (128ms) | `66.7` ×1.40 (164ms) | **`75.3` ×1.28 (282ms)** | — | `7.0 / 5.1%` | `46.5 / 58.6M` |
| **10%** | `49.7` ×2.34 (464ms) | `67.7` ×1.54 (313ms) | **`69.0` ×1.44 (158ms)** | `65.9` ×1.43 (226ms) | `7.3 / 5.9%` | `55.4 / 86.1M` |
| **20%** | `40.8` ×2.99 (373ms) | `70.1` ×1.65 (471ms) | **`66.2` ×1.64 (290ms)** | — | `7.8 / 6.5%` | `55.8 / 84.9M` |
| **30%** | `35.5` ×3.81 (579ms) | `62.2` ×1.97 (612ms) | **`58.1` ×1.96 (270ms)** | — | `7.7 / 6.2%` | `56.8 / 89.3M` |
| **40%** | `23.5` ×4.61 (2751ms) | `48.4` ×2.50 (1220ms) | **`53.2` ×2.38 (308ms)** | — | `8.5 / 6.5%` | `59.5 / 106.3M` |

### Key Findings on Tightly Capped `100 Mbit/s` Links

1. **Across-the-board progression (`v1.4.1` → `Hybrid` → `Current`)**:
   - `0%`: `45.4` ×2.34 → `81.3` ×1.11 (194ms) → **`85.7 Mbit/s` ×1.11 (`142 ms`)** (`1.89×` faster, wire cost `-53%`; `def250` `75.3 → 81.7 Mbit/s` ×1.11).
   - `10%`: `49.7` ×2.34 (464ms) → `67.7` ×1.54 (313ms) → **`69.0 Mbit/s` ×1.44 (`158 ms`)** (`def250` `54.6 → 65.9 Mbit/s` ×1.43).
   - `20%–30%`: vs `v1.4.1`, throughput rose **`1.62×–1.64×`** (`40.8 → 66.2`, `35.5 → 58.1 Mbit/s`) while wire cost fell from `×2.99–×3.81` to **`×1.64–×1.96`** and latency fell **`2.1×`** (`579 → 270 ms` at `30%`).
   - `40%`: `23.5` ×4.61 (2751ms) → `48.4` ×2.50 (1220ms) → **`53.2 Mbit/s` ×2.38 (`308 ms`)** (**`2.26×` faster**, **`8.9×` lower latency** vs `v1.4.1`, **`4.0×` lower latency** vs `Hybrid`).
2. **Why `20%–40%` latency dropped dramatically**: `K=40` binomial-confidence parity (`40/17` at `20%`, `40/27` at `30%`, `40/38` at `40%`) keeps block survival at `95%–97.6%`, `2× SRTT` RTO headroom eliminates spurious Startup RTO storms, and `2 ms` shortened-RS tail-closing FEC protects small `64 kB` responses directly without waiting for full shard sets or RTOs.
3. **Lower CPU and compact RSS**: Compared with `v1.4.1` (`10.0–18.1%` server / `16.6–23.0%` client CPU, `72.9–81.4 / 75.1–85.7 MiB` RSS), `1 ms` TPACKET_V3 batching and pure-ACK bypass drop `Current` CPU to **`6.5–8.5%` server / `4.5–6.5%` client** while keeping server RSS at **`44.9–59.5 MiB`**.

---

## 2. Unlimited Peak Bandwidth & Resource Usage (No Rate Cap)

Removed the `100 Mbit/s` `netem` cap to measure **true peak single-thread throughput**, **wire cost**, **latency**, **CPU % (`srv / cli`, 1 core = 100%)**, and **RSS (`srv / cli MiB`)** over `12 s` downloads. On lossy runs, paced `auto` runs use `bw=600` (`10%`) / `500` (`20%`) and `stripe_conns: auto` (`1..3` adaptive pipes).

| Scenario | Config | `Current` (`Mbit/s`) | `MB/s` | Wire Cost | `64 kB` Med | CPU `srv / cli` | RSS `srv / cli` | Prior (`v1.4.1` → `Hybrid`) |
| :--- | :--- | ---: | ---: | :---: | :---: | :---: | :---: | :---: |
| **`0 ms`, `0%` loss**<br>*(software ceiling)* | `s3 brutal unpaced (static)` | **`4,388.8`** | `523.18` | `×1.09` | `19ms` | `261.2 / 184.5%` | `127.2 / 292.8M` | `—` → `4,517.3` |
| | `s3 brutal unpaced (fastcgo)` | **`4,370.9`** | `521.06` | `×1.09` | `19ms` | `252.4 / 177.9%` | `127.1 / 303.8M` | `4,846.1 (336.5% CPU)` → `4,342.9` |
| | `s1 fast3 unpaced (static)` | `2,035.9` | `242.70` | `×1.08` | `15ms` | `110.1 / 102.4%` | `52.4 / 51.5M` | `—` → `2,132.0` |
| | `s1 fast3 unpaced (fastcgo)` | `1,353.5` | `161.36` | `×1.08` | `19ms` | `72.9 / 66.4%` | `57.4 / 56.7M` | `—` → `2,089.8` |
| | `auto fastcgo auto_tune` | **`1,727.2`** | `205.90` | `×1.09` | `16ms` | `78.1 / 45.1%` | `52.4 / 62.5M` | `656.2 (s1) / 1,199.9 (s3)` → `1,492.7` |
| **`40 ms`, `0%` loss** | `auto fastcgo auto_tune` | **`647.5`** | `77.18` | `×1.10` | `51ms` | `31.2 / 20.2%` | `67.5 / 77.1M` | `821.6 (s1) / 283.1 (s3)` → `586.0` |
| **`40 ms`, `10%` loss** | `auto fastcgo auto_tune (bw=600)` | **`1,296.6`** | `154.57` | `×1.43` | **`58ms`** | `102.4 / 71.5%` | `86.5 / 300.4M` | `592.5 ×1.61 (130ms)` → `1,119.3 ×1.53 (123ms)` |
| **`120 ms`, `0%` loss** | `auto fastcgo auto_tune` | **`272.7`** | `32.51` | `×1.12` | `135ms` | `13.0 / 8.7%` | `63.4 / 78.6M` | `367.7 (s1) / 607.7 (s3)` → `231.0` |
| **`120 ms`, `10%` loss** | `auto fastcgo auto_tune (bw=600)`\* | `364.5` | `43.45` | `×1.46` | `135ms` | `21.9 / 17.5%` | `71.6 / 129.3M` | `578.7 ×1.62 (251ms)` → `650.9 ×1.58 (140ms)` |
| **`120 ms`, `20%` loss** | `auto fastcgo auto_tune (bw=500)` | **`680.8`** | `81.16` | `×1.67` | **`133ms`** | `54.9 / 42.9%` | `105.0 / 333.8M` | `467.6 ×2.07 (366ms)` → `415.7 ×1.69 (720ms)` |

*\*In this single `12 s` cold-start run, `auto-stripe` switched `pipes=1->3` near `t=11 s`, so the bulk transfer ran on `1` pipe (`364.5 Mbit/s`, `×1.46`, `135 ms`). In the `15 s` diagnostic run where `auto-stripe` engaged `3` pipes before the bulk stream started, throughput reached **`777.8 Mbit/s` (`×1.48`, `135 ms`, `58.5 / 44.2%` CPU)**.*

### Peak & Resource Highlights

- **Pipeline ceiling (`0 ms / 0%`)**: Unpaced `stripe_conns: 3` reaches **`4,388.8 Mbit/s`** (`static`, `×1.09`) / **`4,370.9 Mbit/s`** (`fastcgo`, `×1.09`) with **`252.4–261.2%` server CPU** (down from `336.5%` in `v1.4.1`). Single-pipe unpaced `fast3` hits **`2,035.9 Mbit/s`** (`static`, `×1.08`, `~52 MiB` RSS) / `1,353.5 Mbit/s` (`fastcgo` single run, `72.9%` CPU), and `auto` (`stripe_conns: auto`, `1` pipe on clean `0%`) rose to **`1,727.2 Mbit/s`** (`×1.09`, `78.1 / 45.1%` CPU, `+15.7%` vs `Hybrid` and `2.63×` vs `v1.4.1` `s1`).
- **High-speed lossy gains (`40 ms / 10%`, `120 ms / 10%`, `120 ms / 20%`)**:
  - `40 ms / 10%`: **`1,296.6 Mbit/s`** (`×1.43`, **`58 ms`**) — **`2.19×` faster** than `v1.4.1` `s3` (`592.5 Mbit/s`) and **`2.1×` lower latency** than `Hybrid` (`123 ms`).
  - `120 ms / 10%`: `364.5 Mbit/s` on `1` pipe during `12 s` cold-start (**`777.8 Mbit/s` `×1.48` `135 ms`** once `3` pipes engage, `+19.5%` vs `Hybrid` and `+34.4%` vs `v1.4.1` `s3`).
  - `120 ms / 20%`: **`680.8 Mbit/s`** (`×1.67`, **`133 ms`**) — **`+63.8%` faster** and **`5.4×` lower latency** than `Hybrid` (`415.7 Mbit/s`, `720 ms`), and **`+45.6%` faster** with **`-19%` wire cost** vs `v1.4.1` `s3` (`467.6 Mbit/s`, `×2.07`, `366 ms`).
- **Clean high-BDP trade-off (`120 ms / 0%`)**: `stripe_conns: auto` intentionally keeps **`1` pipe** on `0%` loss (`272.7 Mbit/s`, `×1.12`, `63.4 / 78.6 MiB` RSS, `+18.1%` vs `Hybrid` `231.0 Mbit/s`); set explicit `stripe_conns: 3` or unpaced mode if maximum single-stream clean high-BDP throughput is desired.
- **CPU & memory efficiency**: At `120 ms / 20%`, server CPU efficiency is **`0.081%` CPU per Mbit/s** (`54.9% / 680.8 Mbit/s`, down from `0.113%` in `v1.4.1` `s3`). Single-pipe clean runs keep RSS compact at **`52–68 / 52–79 MiB`**, while 3-pipe lossy peak runs reach **`86.5–105.0 / 300.4–333.8 MiB`**.

---

## 3. Bandwidth Scaling Verification (`20M–500M`, `120 ms` RTT)

Symmetric `rate`-limited `netem` across `20 / 50 / 100 / 200 / 500 Mbit/s` (`120 ms` RTT, `limit 20000`, `12 s` downloads). `Hybrid` and `Current` use **`stripe_conns: auto`**, `auto_tune: true`, and `auto_fec: true`: `bw=rate` sets `bandwidth_mbps = rate`, while `def250` keeps the default `bandwidth_mbps: 250`. (`v1.4.1` used fixed `stripe_conns: 1` with its conservative `safe` target or `def250`.)

| Rate / Loss | `v1.4.1` (`s1`, `safe`) | `v1.4.1` (`s1`, `def250`) | `Hybrid` (`auto`, `bw=rate`) | `Hybrid` (`auto`, `def250`) | `Current` (`auto`, `bw=rate`) | `Current` (`auto`, `def250`) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **20M / 0%** | `10.2` ×1.84 | `8.4` ×6.42 | `15.7` ×1.17 | `8.9` ×2.13 | **`16.5` ×1.12** | **`17.3` ×1.10** |
| **50M / 0%** | `14.3` ×2.13 | `19.8` ×3.45 | `38.4` ×1.14 | `32.3` ×1.34 | **`40.9` ×1.12** | **`41.2` ×1.12** |
| **100M / 0%** | `30.2` ×1.90 | `40.7` ×2.78 | `79.8` ×1.16 | `70.8` ×1.21 | **`82.7` ×1.12** | **`82.1` ×1.11** |
| **200M / 0%** | `98.3` ×2.10 | `88.1` ×2.37 | `151.2` ×1.12 | `152.4` ×1.21 | `143.2` ×1.11 | `144.9` ×1.11 |
| **500M / 0%** | `336.8` ×1.40 | `310.4` ×1.20 | `285.1` ×1.16 | `173.6` ×1.13 | `202.8` ×1.10 | `222.4` ×1.11 |
| **20M / 10%** | `8.1` ×2.20 | `2.0` ×24.03 | `11.3` ×1.56 | `8.6` ×2.22 | **`14.1` ×1.46** | **`12.8` ×1.47** |
| **50M / 10%** | `20.1` ×2.14 | `15.9` ×3.61 | `34.5` ×1.53 | `26.2` ×1.84 | `33.6` ×1.45 | **`35.2` ×1.41** |
| **100M / 10%** | `43.6` ×2.79 | `43.9` ×2.72 | `66.1` ×1.55 | `59.6` ×1.60 | **`71.8` ×1.40** | **`67.0` ×1.42** |
| **200M / 10%** | `84.5` ×2.60 | `92.3` ×2.20 | `132.2` ×1.56 | `118.6` ×1.60 | **`133.8` ×1.44** | **`123.2` ×1.44** |
| **500M / 10%** | `193.9` ×1.68 | `207.0` ×1.63 | `314.9` ×1.57 | `302.1` ×1.55 | `307.1` ×1.52 | **`304.9` ×1.47** |

### Practical Tuning Takeaways

- **`stripe_conns: auto` is now the default**: Clients automatically stay at **`1` pipe** on clean (`0%`), low-capacity (`<80 Mbps`), or congested links, and scale to **`2–3` pipes** on lossy links — no manual `--stripe 1` vs `--stripe 3` tuning is required.
- **Over-configured default `bandwidth_mbps: 250` now converges near tuned configs**: With BBR Startup + Careful Resume, `def250` on `20M / 0%` jumped from `8.4 ×6.42` (`v1.4.1`) / `8.9 ×2.13` (`Hybrid`) to **`17.3 ×1.10`** (`1.94×` faster vs `Hybrid`), and on `20M / 10%` jumped **`6.4×`** from `v1.4.1` `2.0` (`×24.03`) / **`1.49×`** from `Hybrid` `8.6` (`×2.22`) to **`12.8 Mbit/s` (`×1.47`)**. Across `50M–500M`, `def250` matches or trails explicit `bandwidth_mbps` by only `0%–9%`. Sizing `bandwidth_mbps` via `./scripts/bench-bandwidth.sh` (see [bandwidth-tuning.md](bandwidth-tuning.md)) remains helpful for fastest cold-start on small VPSes (`14.1 ×1.46` on `20M/10%`).
- **Even flatter, lower wire cost across every rate**: At `0%` loss, wire cost dropped from `×1.20–×6.42` (`v1.4.1`) and `×1.12–×1.17` (`Hybrid`) down to **`×1.10–×1.12`** across `20M–500M`; at `10%` loss it dropped from `×1.63–×24.03` (`v1.4.1`) and `×1.53–×1.57` (`Hybrid`) down to **`×1.40–×1.52`**. On clean `500M / 0%`, `auto-stripe` stays on `1` pipe (`202.8–222.4 Mbit/s`) after exiting Startup cleanly without overshoot (`×1.10–×1.11`, `134–138 ms`).

---

## 4. Earlier `v1.3` Single-Core `netns` Benchmarks (vs Direct TCP+TLS)

Measured on an `x86_64` host (`veth` + `tc netem`, server pinned to **`GOMAXPROCS=1`**):

| Scenario (`1-stream`, Server `1 vCPU`) | Direct TCP+TLS | `kcp-over-tcp` `fastcgo` (`aes-128-gcm`) | `kcp-over-tcp` `static` (`aes-128-gcm`) |
| :--- | ---: | ---: | ---: |
| **40ms RTT, 0% loss, `1000M`** (`stripe: 3`, 12s) | `86.85 MB/s` | **`121.53 MB/s`** (`1.4×`)<br>CPU `47.5%` (`24.5u/23.0s`), RSS `73.5M / 91.9M` | **`93.49 MB/s`** (`1.1×`)<br>CPU `26.5%` (`13.9u/12.6s`), RSS `57.9M / 76.2M` |
| **40ms RTT, 10% loss, `600M`** (`stripe: 3`, 12s) | `0.10 MB/s` | **`73.13 MB/s`** (**`731×`**)<br>CPU `33.4%` (`18.0u/15.4s`), FEC rec `27,063` | — |
| **160ms RTT, 15% bidir loss, `600M`** (`stripe: 3`, 12s) | `0.01 MB/s` | **`24.96 MB/s`** (**`2,496×`**)<br>CPU `14.4%` (`9.1u/5.2s`), FEC rec `15,433` | — |
| **180ms RTT, 0% loss, `600M→1000M`** (`256 MiB`, `stripe: 1`) | `17.45 MB/s` | **`33.87 MB/s`** (**`1.9×`**)<br>CPU `10.0%` (`5.2u/4.7s`, `7.93s`) | — |

> **Production `PACKET_QDISC_BYPASS` peak (`veth` without `tc`, `GOMAXPROCS=1`, `aes-128-gcm`)**: sustained **`124.94 MB/s` (`1.00 Gbps` goodput)** on 1 single core at `56.0%` CPU (`usr 21.0%`, `sys 35.0%`), `0` lost packets, `0` reconnects.

---

## 5. Live WAN Benchmarks (`1-stream` HTTPS)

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

## 6. Zero-Allocation Micro-Benchmarks (1350B Payload, `x86_64`)

| Operation | Latency | Memory / Allocs |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame` (Eth+IP+TCP + 64-bit Checksum) | **`114.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame` (Zero-copy raw parser + VLAN) | **`112.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64` (1460B) | **`103.4 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSession` (`aes-128-gcm` In-Place) | **`469.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO` (vs Standard CGO `25.80 ns/op`) | **`3.17 ns/op`** (`8.1×` faster) | `0 B/op`, `0 allocs/op` |
