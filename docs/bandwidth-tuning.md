# Bandwidth Sizing & Tuning Guide (`kcp.bandwidth_mbps` & `auto_fec`)

**English** | [简体中文](bandwidth-tuning.zh-CN.md) | [← Back to README](../README.md)

---

## Understanding `kcp.bandwidth_mbps`

`bandwidth_mbps` is **NOT** the VPS datacenter NIC speed reported by a local Speedtest (e.g., 4.5 Gbps inside Tokyo). It is the **target goodput** fed into the Brutal wire-rate compensator:

```text
ActualWireRate = bandwidth_mbps × Active_FEC_Factor × 1.08 / (1 - min(loss, brutal_max_loss))
```

- With **Adaptive FEC (`kcp.auto_fec: true`, default)** on `10/3`, `Active_FEC_Factor` automatically scales from **`1.00×` at <1% loss** up to **`1.30×` at ≥14% loss**, saving up to 30% wire bandwidth & metered traffic on clean links while preserving full Reed-Solomon recovery during evening-peak loss.
- Every proxy path has **three independent bottlenecks**, and `bandwidth_mbps` must match the **narrowest** one:

```text
PathBottleneck = min(VPS_Upload_Port, Local_Broadband_Down, Cross_Border_ISP_Route)
```

> **Why a 4.5 Gbps VPS should NOT use `bandwidth_mbps: 4500`**: A local Speedtest on the VPS only measures its datacenter NIC (`VPS_Upload_Port`). If the cross-border ISP exit (`Cross_Border_ISP_Route`) only passes ~300–500 Mbps of raw wire packets, setting `bandwidth_mbps: 4500` floods the border router at multi-gigabit line rate, causing >90% tail-drop and severe KCP RTO storms that **cut single-thread speed in half**.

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

> **Rule of Thumb**: On the **server**, set `bandwidth_mbps` to the node's own sweet spot (`min(VPS_Upload_Port, Cross_Border_Route)`); on the **client**, set it to your local broadband downlink (or leave default `250`). Both ends automatically negotiate `min(server, client)` per IP. Also set **`max_bandwidth_mbps`** explicitly on both ends (e.g. `200`, `300`, `1000`, `2500`) to cap `auto_tune` probing at the true port ceiling instead of defaulting to `min(2500, max(1000, 2 × bandwidth_mbps))`.
