# Bandwidth Tuning & Auto-Tune Guide (`kcp.bandwidth_mbps` / `max_bandwidth_mbps` / `auto_tune`)

**English** | [简体中文](bandwidth-tuning.zh-CN.md) | [← Back to README](../README.md)

---

## Core Parameter Roles

- **`kcp.auto_tune` (default `true`, `brutal` mode only)**: Dynamically adapts the wire rate from live delivery, RTT, and loss across daytime/peak-hour shifts and ISP policers; no manual twice-daily edits to `bandwidth_mbps` are needed.
- **`kcp.max_bandwidth_mbps` (recommended on both sides)**: Sets the hard physical port or cross-border ceiling (e.g., `200`, `300`, `1000`, `2500`). Both ends negotiate the smaller value automatically; when unset, `auto_tune` may probe up to `min(2500, max(1000, 2 × bandwidth_mbps))`. In multi-endpoint client configs, the top-level value acts as a **local environment ceiling** clamping every endpoint via `min(global, endpoint)`.
- **`kcp.max_down_bandwidth_mbps` / `kcp.max_up_bandwidth_mbps` (optional, strongly recommended for asymmetric home lines)**: Set separate inbound (RX) and outbound (TX) ceilings in Mbps (e.g., `1000` down / `60`–`100` up on asymmetric home fiber). Each direction is clamped by `max_bandwidth_mbps` (and by the client top-level value in multi-endpoint configs), then negotiated independently with the peer via `ctrlOpInitV2` (`min(server_tx, client_rx)` and `min(server_rx, client_tx)`) so high-capacity servers never overrun the client's local broadband ceiling, and the client's upload never overdrives a narrow ISP uplink policer. In `v2.0.0`, hard-policer overrun protection and bidirectional (TX+RX) Express lane isolation also prevent FEC death spirals and loaded-upload latency spikes even before a manual cap is configured.
- **`kcp.bandwidth_mbps` (default `250`)**: Acts as a soft initial hint when `auto_tune` is enabled, or as the fixed pacing target when `auto_tune: false`. Never copy your datacenter Speedtest NIC speed—align to `min(VPS_Upload_Port, Local_Broadband_Down, Cross_Border_Exit)`.
- **`kcp.auto_fec` (default `true`) & `stripe_conns` (default `auto`)**: Scales FEC parity down under low loss to save traffic and raises redundancy under loss; striped pipes adjust automatically from RTT, loss, and bandwidth utilization (pin `stripe_conns: 1` only on narrow `≤50M` links).

---

## Recommended Configuration & Scenarios

```yaml
# Client-side option
stripe_conns: auto

kcp:
  mode: brutal
  auto_tune: true         # enabled by default; adapts day & night
  auto_fec: true          # enabled by default; adjusts parity with loss
  bandwidth_mbps: 250     # initial hint
  max_bandwidth_mbps: 500 # replace with real port/exit ceiling (200 / 300 / 1000 / 2500)
  # Optional asymmetric RX/TX ceilings (each clamped by max_bandwidth_mbps and negotiated per direction):
  # max_down_bandwidth_mbps: 1000
  # max_up_bandwidth_mbps: 100
```

> Clients persist FEC and time-of-day priors in `fec-memory.json` (Linux root systemd default: `/var/lib/kcp-over-tcp/fec-memory.json`); set `kcp.fec_memory_path: "none"` to disable persistence.

| Scenario | `bandwidth_mbps` | `max_bandwidth_mbps` | `stripe_conns` / Notes |
| :--- | :---: | :---: | :--- |
| **General / Default** | `250` | Real port cap | `auto`, `auto_fec: true` |
| **20M–50M Small / Metered VPS** | `15–35` | `20–50` | `1`; use `sndwnd/rcvwnd: 1024`, `brutal_burst_kb: 16`, `brutal_max_loss: 0.30`; set `data_shards: 0` & `parity_shards: 0` to disable FEC on strict metered plans |
| **200M–300M Port** | `200` | `200` or `300` | `auto`, `auto_fec: true` |
| **1G / 2.5G Port** | `250–600` | `1000` or `2500` | `auto`, `auto_fec: true`, `sndwnd/rcvwnd: 8192` |
| **Asymmetric Home Fiber (Client)** | `250` | `max_down: 1000`, `max_up: 60–100` | Set top-level on multi-endpoint clients (`max_up` slightly above your real ISP upload cap, e.g., `60` for 50M uplink) so every VPS clamps to `min(global, endpoint)` per direction without limiting downloads |

---

## Low-Traffic Sizing Script (`scripts/bench-bandwidth.sh`)

[scripts/bench-bandwidth.sh](../scripts/bench-bandwidth.sh) is bundled in Linux releases (and invoked via `--auto-bandwidth` in `deploy.sh`). It uses lightweight probes suitable for metered and small-port VPSes:

```bash
# 1. VPS server: measure sustained upload & print recommended params (~3 MiB on <=60M, ~43 MiB on larger ports)
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500
#    Or via deploy.sh: ./scripts/deploy.sh bench server --fec 10/3

# 2. Client read-only probe: measure RTT/loss + single-thread HTTPS speed (~4 MiB default, no config edits)
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. Linux client inflection sweep (early-stops to save traffic, restores config on exit; presets: small | medium | large)
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small
```

---

## Static Mode (`auto_tune: false`)

Disable `auto_tune` only when you explicitly want fixed-rate pacing. Actual wire rate follows:

```text
WireRate = bandwidth_mbps × Active_FEC_Factor × 1.08 / (1 - min(loss, brutal_max_loss))
```

Keep `bandwidth_mbps` below the narrowest bottleneck (`min(VPS_Upload_Port, Local_Broadband_Down, Cross_Border_Exit)`) to avoid tail-drop and retransmission storms.
