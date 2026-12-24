# Bandwidth Sizing, Real-Time Auto-Tuning & Day/Night Guide (`kcp.bandwidth_mbps` / `auto_tune` / `auto_fec`)

**English** | [简体中文](bandwidth-tuning.zh-CN.md) | [← Back to README](../README.md)

---

## Understanding `kcp.bandwidth_mbps` vs. `kcp.max_bandwidth_mbps`

`bandwidth_mbps` is **NOT** the VPS datacenter NIC speed reported by a local Speedtest (e.g., 4.5 Gbps inside Tokyo). The two knobs serve distinct roles:

- **`bandwidth_mbps`**: With default `auto_tune: true`, acts as a **soft initial hint and static fallback** (client & server automatically negotiate `min(server, client)` on connect). Only when `auto_tune: false` does it act as a fixed Brutal compensation target.
- **`max_bandwidth_mbps`**: Hard physical port ceiling for `auto_tune` upward probing. Explicitly set it on both sides (e.g., `200`, `300`, `1000`, `2500`) to avoid defaulting to `min(2500, max(1000, 2 × bandwidth_mbps))`.

In static Brutal mode (`auto_tune: false`), actual wire rate follows:

```text
ActualWireRate = bandwidth_mbps × Active_FEC_Factor × 1.08 / (1 - min(loss, brutal_max_loss))
```

- With **`auto_tune: true` (default)**, `effectiveTargetBps` directly represents the controlled wire-rate budget, continuously adapted from live ACKed delivery, RTT delay gradient, and receiver-side pre-FEC loss reports.
- With **Adaptive FEC (`kcp.auto_fec: true`, default)** across dynamic multi-tier RS (`10/3`, `20/8`, `20/12`, and extended `K=40` tiers), `Active_FEC_Factor` drops to **`1.00×` at <1% loss** (saving up to 30% wire bandwidth & metered traffic) and scales dynamically up to `60%–95%` under sustained random loss, with hard-policer rollback guards covering both `loss` and `ext-loss`.
- Every proxy path has **three independent bottlenecks**, and `max_bandwidth_mbps` must match the **narrowest** one:

```text
PathBottleneck = min(VPS_Upload_Port, Local_Broadband_Down, Cross_Border_ISP_Route)
```

> **Why a 4.5 Gbps VPS should NOT use `bandwidth_mbps: 4500`**: A local Speedtest on the VPS only measures its datacenter NIC (`VPS_Upload_Port`). If the cross-border ISP exit (`Cross_Border_ISP_Route`) only passes ~300–500 Mbps of raw wire packets, running static Brutal at `4500` floods the border router at multi-gigabit line rate, causing >90% tail-drop and severe KCP RTO storms that **cut single-thread speed in half**.

---

## Day/Night Route Adaptation & Real-Time Auto-Tuning (`kcp.auto_tune`)

Cross-border paths often behave very differently between daytime (low loss, low RTT, wide headroom) and evening peak hours (heavy loss, BGP reroutes raising base RTT, sudden bufferless ISP policers). **You do not need to edit `bandwidth_mbps` twice a day.** Default `kcp.auto_tune: true` combines proven ideas from four open-source congestion-control designs:

| Upstream Idea | Mechanism in `kcp-over-tcp` | Day/Night Problem Solved |
| :--- | :--- | :--- |
| **BBRv2 / BBRv3** | 3-sample windowed max-filter (`winMaxFilter`, modeled on Linux `win_minmax`: `10s` TX / `10min` RX), active `PROBE_RTT` (`0.5×` drain), app-limited `probeUp` guard | Eliminates monotonic lifetime peaks so daytime speed never poisons evening memory; prevents random loss during small/app-limited flows from ratcheting down target rate |
| **PCC Vivace + `phaseFate`** | Cruise loss-overload detector + **delivery-anchored `ProbeDown`** (`0.35–0.80×`, anchored to `0.90×` delivered rate), delivery-invariance (`>=88%`) & loss-relief checks, excess-loss utility guard | Converges quickly when a 500M daytime link drops to a 100M flat-RTT bufferless evening policer, without collapsing under genuine 25% random loss |
| **WebRTC GCC Trendline** | 8-sample OLS RTT slope estimator (`rttTrendEstimator`) paired with `PROBE_RTT` | Distinguishes evening BGP base-RTT shifts (e.g., `80ms→140ms`, rebases `minSRTT` & clears stale cap) from standing bufferbloat (keeps `minSRTT` & trims `×0.94`) |
| **IETF Careful Resume + Diurnal Memory** | 6-slot (`00-04`..`20-24`) EWMA time-of-day memory (`12h–7d` prior) in `fec-memory.json` + **Safe Retreat** (`>1.35×+20ms` or `<0.5×` RTT deviation restarts `bbrStartup`) | Starts next day's sessions with matching daytime or peak-hour bandwidth/FEC priors, while retreating immediately if the route shifted |
| **Idle Anti-Snap, `ext-loss` Rollback & Hysteresis** | Short idles (`<30s`) preserve learned evening caps; extended idles (`>=30s`) clear stale caps and restart `bbrStartup` at `0.85×`; `ext-loss` arms `fecProbeActive` (under BBR fixed wire budget, `>=22%` relative loss reduction with `>=75%` goodput retained passes; real rollback resets peak/cruise filters and clamps rejected `probeUp` monotonically); `ext-down` adds `4s` post-escalation hold, `2.5s` step spacing, `10%` deadband, and tiered step cap | Prevents blasting evening policers after every browsing pause, avoids false rollbacks on high random loss, and eliminates 1-second `ext-down`↔`ext-loss` oscillation |
| **Utilization & High-RTT `auto-stripe`** | High-RTT high-BDP routes (`SRTT >= 100ms`, `cap >= 300 Mbps`) hold `>=3` pipes during bulk transfer even at `0%` loss; under-utilized bulk flows (`>= 16 Mbps`, `< 55%` of `max_bandwidth_mbps`) step gradually with a `+15%` marginal-gain guard (`60s` ceiling on revert); `perPipeBDP`/`senderQueueCap` divide by active sessions only | Prevents clean trans-Pacific routes from stalling at single-4-tuple TCP limits (`~50–60 Mbps`) and stops idle standby slots from dividing active `sndwnd` by `8` |

### Open-Source Comparison: RTT Rise Without Packet Loss

| Algorithm | Behavior on Lossless RTT Increase | Upside | Impact on Cross-Border Peak-Hour Paths |
| :--- | :--- | :--- | :--- |
| **CUBIC / Reno** | **Does not cut rate on RTT rise** (loss/ECN driven only), though larger RTT slows window growth and throughput (`W/RTT`) if window-limited | Immune to jitter / reroute delay false backoffs | Holds steady without loss, but any loss still triggers harsh backoff |
| **BBRv1 / BBRv2 / BBRv3** | Anchors to `BtlBw` and `RTprop`; **does not proactively slash target solely on RTT rise**, though `cwnd_gain × BDP` caps in-flight bytes until `PROBE_RTT` refreshes `RTprop` | Tolerates shallow-queue jitter; separates bandwidth from queueing delay | BBRv1 can overfill buffers; BBRv2/v3 are safer, but a stuck-low `minRTT` can still starve single-stream BDP |
| **Hysteria2 Brutal** | **Ignores RTT entirely**, pacing strictly at configured rate (`1/(1-loss)` compensation) | Zero throughput drop even when lossless RTT jumps (e.g., `30ms→170ms`) | Cannot self-retreat when hitting a real bufferless policer |
| **PCC Vivace** | Utility `U = f(Throughput) - g(RTT_gradient) - h(Loss)`: a rising RTT slope trims rate even at 0% loss | Catches building queues early | Prone to false trims during BGP shifts or asymmetric return-path jitter |
| **Copa / Vegas / LEDBAT** | Explicitly targets low queueing delay `d = RTT - minRTT` (e.g., Copa `rate ∝ 1/(δ·d)`); **reduces rate even at 0% loss** | Minimal bufferbloat and great interactivity | Over-sensitive to shared queues, QoS floors, and reroutes; can pin speed near the floor |
| **WebRTC GCC** | Enters `DECREASE` only while **delay gradient is positive** (`Trendline > threshold`); flat high RTT returns to `HOLD/INCREASE` | Distinguishes growing queues from steady elevated RTT | Transient lossless slope noise can still cause brief trims |
| **`kcp-over-tcp` `auto_tune`** | Splits **`auto_fec` scale-down** (strict lossless: `retrans < 1%`, `lossEWMA < 1.5%`, non-RTO, fresh peer OOB loss `< 2%`) from **rate-throttling immunity (`losslessRate`)** (post-FEC KCP loss `< 3%`, non-RTO, fresh peer OOB loss `< 15%`), and raises the KCP BDP `sndwnd` clamp threshold to `lossEWMA >= 4%` (otherwise `refSRTT` stays unclamped up to `500ms` instead of `2×minSRTT`): **skips** `queue-bloat` / `rtt-bloat` / `standing-queue` rate cuts and lets `probeUp` advance on delivery gain; flat elevated RTT refreshes baseline via `4s` `probeRTT` or `3s` `drain-rtt-rebase` | Combines Brutal's lossless-RTT immunity with BBRv3/GCC congestion safety while avoiding false backoff spirals under mild evening residual loss (`1%–1.7%`) | Lossless or mildly FEC-covered `27ms→174ms` shifts keep full single-thread BDP speed; backoff fires only with genuine loss or complete delivery stall (`<floorBps`) |

### Comparison on Day/Night Cross-Border Links

| Algorithm | Flat-RTT Evening Hard Policer | Pure Random Loss (e.g. 25%) | BGP RTT Shift (80→140ms) | Cross-Period Cold Start |
| :--- | :---: | :---: | :---: | :---: |
| **CUBIC / Reno** | Backs off, slow recovery | Severe collapse (`1/√p`) | Slow convergence | Full slow start |
| **Hysteria2 Static Brutal** | Manual day/night tuning needed | Full-rate recovery | Unaware | Immediate fixed rate |
| **QUIC BBRv1 / v3** | v1 overshoots; v3 safer | Conservative under high loss | Periodic `PROBE_RTT` | No diurnal prior |
| **`kcp-over-tcp` `auto_tune` (Hybrid)** | Delivery-anchored `ProbeDown` | Holds rate via `phaseFate` | 4s `Trendline + PROBE_RTT` | 6-slot diurnal + Safe Retreat |

### Recommended Config for Variable Day/Night VPSes

```yaml
kcp:
  mode: brutal
  auto_tune: true         # enabled by default; adapts continuously day & night
  auto_fec: true          # enabled by default; 0%–95% dynamic RS parity
  bandwidth_mbps: 250     # soft initial hint (no twice-daily edits needed)
  max_bandwidth_mbps: 500 # set to real port/exit hard ceiling (200 / 300 / 500 / 1000)
```

> Run `./scripts/bench-bandwidth.sh server` once during initial deployment to pick an accurate `max_bandwidth_mbps`; ongoing day/night shifts are handled automatically by `auto_tune`, `auto_fec`, and `fec-memory.json` (Linux root systemd default: `/var/lib/kcp-over-tcp/fec-memory.json`).

---

## Lightweight Bandwidth Sizing Script (`scripts/bench-bandwidth.sh`)

`scripts/bench-bandwidth.sh` (also bundled in Linux releases and callable via `./scripts/deploy.sh bench ...`) is zero-dependency and designed for **metered/pay-per-GB** and **20 Mbps small-bandwidth** VPSes (never runs heavy 200–400 MiB Ookla speedtests unless explicitly requested via `--detailed` or `--method speedtest`):

```bash
# 1. On your VPS (~3 MiB on <=60M VPSes; ~43 MiB burst-drain + steady-state on >60M VPSes):
#    Measures true sustained upload port & prints recommended bandwidth_mbps, stripe_conns, burst & deploy command
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500
# Equivalent via deploy.sh (or pass --auto-bandwidth during server deployment):
./scripts/deploy.sh bench server --fec 10/3
# If large burst-vs-steady variance (>=2x) is detected, run detailed check (skip on strict metered plans):
./scripts/bench-bandwidth.sh server --detailed --fec 10/3

# 2. On your client (read-only, ~4 MiB default): measure live ICMP RTT/loss + single-thread HTTPS speed
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. On your Linux client: low-traffic inflection sweep (~4 MiB/step, auto early-stops at plateau/drop,
#    always restores config on exit/Ctrl-C; presets: small | medium | large):
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small   # 20M small VPS (~12-16 MiB total); for 1G VPS use --preset large --size-mb 6
```

---

## Step-by-Step Sizing Formula

1. **Zero-Config Default (Recommended for Most Users)**:
   Leave `bandwidth_mbps` at the built-in default (**`250`**). Client and server automatically negotiate `min(server_mbps, client_mbps)` per client IP, and Brutal overload self-protection automatically backs off if a hard-capped port collapses.
2. **Small / Hard-Capped Port VPS (`VPS_Upload_Port ≤ 350 Mbps`, e.g. 20M / 200M / 300M)**:
   Run `./scripts/bench-bandwidth.sh server` (~3 MiB on `<=60M`, ~43 MiB on `>60M`) to measure sustained upload speed, then apply:
   ```text
   Recommended bandwidth_mbps ≈ min(VPS_Sustained_Upload, Local_Broadband_Down) × K
   ```
   - **20M–50M Small-Bandwidth / Lossy / Metered VPS**: Use `K = 0.65 – 0.75` (e.g., **20M port** with `FEC 10/3` → **`12–14`**), set **`stripe_conns: 1`** (prevents multi-pipe contention on narrow pipes), **`brutal_max_loss: 0.30`**, **`brutal_burst_kb: 16`**, and `sndwnd/rcvwnd: 1024`. Keep `auto_fec: true` (default) to automatically drop parity overhead when loss clears, or use `FEC 0/0` on strict metered plans.
   - **200M–300M High-Loss with `FEC 10/3`**: `K = 0.70 – 0.80` (e.g., `200M` hard cap → **`140`**, `285M` port → **`200–220`**).
   - **200M–300M Clean Low-Loss or `FEC 0/0`**: `K = 0.85 – 0.95` (e.g., `200M` clean port → **`180–200`** with `stripe_conns: 1`; `312M` port → **`300`**).
3. **Large-Port VPS (`VPS_Upload_Port > 350 Mbps`, Cross-Border Route Limited)**:
   `bench-bandwidth.sh server` sets the recommended server ceiling to ~90% of measured steady-state port (matching the top of the client `sweep` ladder), and you can refine the exact cross-border inflection point on your client in ~1 minute with `sweep` (auto early-stops at plateau or dip).

| Typical Scenario | `VPS_Upload_Port` | Recommended `bandwidth_mbps` | Recommended `stripe_conns` / Notes |
| :--- | :---: | :---: | :--- |
| **Default / Unknown** | Any | **`250`** (default, auto-negotiated) | `3` (`auto_fec: true`) |
| **20M–50M Small Port (Lossy / Metered)** | `20 – 50 Mbps` | **`12 – 35`** (20M → **`14`**) | **`1`** (`wnd: 1024`, `burst: 16`, `max_loss: 0.30`, `auto_fec: true`) |
| **200M Hard-Capped Port (Lossy / Clean)** | `200 Mbps` | **`140`** (lossy) / **`180–200`** (clean) | `3` (lossy) / `1` (clean) |
| **300M Port (High Loss / Asymmetric)** | `280 – 312 Mbps` | **`200 – 300`** | `3` |
| **1G / 10G Port (Severe Evening Loss)** | `≥ 1000 Mbps` | **`300 – 450`** | `3` |
| **1G / 10G Port (Good Cross-Border Route)** | `≥ 1000 Mbps` | **`500 – 700`** | `3` |

> **Rule of Thumb**: On the **server**, set `bandwidth_mbps` to the node's own sweet spot (`min(VPS_Upload_Port, Cross_Border_Route)`); on the **client**, set it to your local broadband downlink (or leave default `250`). Both ends automatically negotiate `min(server, client)` per IP. Also set **`max_bandwidth_mbps`** explicitly on both ends (e.g. `200`, `300`, `1000`, `2500`) to cap `auto_tune` probing at the true port ceiling instead of defaulting to `min(2500, max(1000, 2 × bandwidth_mbps))`; with default `auto_tune: true`, no manual day/night changes to `bandwidth_mbps` are required.
