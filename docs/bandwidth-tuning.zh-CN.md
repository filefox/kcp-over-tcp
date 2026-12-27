# 带宽调优与自适应指南（`kcp.bandwidth_mbps` / `max_bandwidth_mbps` / `auto_tune`）

[English](bandwidth-tuning.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

## 核心参数分工

- **`kcp.auto_tune`（默认 `true`，仅 `brutal` 模式）**：根据实时交付速率、RTT 与丢包变化自动调节发包速率，覆盖白天/晚高峰波动与线路限速，日常无需手动改 `bandwidth_mbps`。
- **`kcp.max_bandwidth_mbps`（建议两端显式配置）**：设置真实物理端口或国际出口上限（如 `200`、`300`、`1000`、`2500`）。两端建连会自动取较小值生效；未设置时默认上探至 `min(2500, max(1000, 2 × bandwidth_mbps))`。在客户端多节点配置中，顶层值作为**本地环境总上限**对所有节点取 `min(全局, 节点)`。
- **`kcp.max_down_bandwidth_mbps` / `kcp.max_up_bandwidth_mbps`（可选，非对称家宽强烈推荐）**：分别设置入站（RX）与出站（TX）探测上限（Mbps，例如 1000M 下行 / 50M 上行家宽可设 `max_down: 1000`、`max_up: 60`）。各方向先受 `max_bandwidth_mbps`（以及客户端顶层全局值）钳制，再在 `ctrlOpInitV2` 中分方向与对端协商（`min(server_tx, client_rx)`、`min(server_rx, client_tx)`），既避免大口子服务端超发打爆本地下行，也避免客户端上传打爆窄上行限速器。`v2.0.0` 同时内置了非对称硬限速器防 FEC 死循环保护与上下行双向 Express 快车道隔离，即使未手动配 `max_up` 也能快速收敛并维持极低并发延迟。
- **`kcp.bandwidth_mbps`（默认 `250`）**：开启 `auto_tune` 时仅作初始提示值；关闭 `auto_tune` 时作固定目标线速。切勿直接填写机房本地 Speedtest 网卡速率，应对齐 `min(VPS 上行口, 本地宽带下行, 跨境出口可用带宽)`。
- **`kcp.auto_fec`（默认 `true`）与 `stripe_conns`（默认 `auto`）**：低丢包时自动减少 FEC 校验分片以省流，高丢包时自动提升冗余；多管道默认按延迟、丢包与带宽利用率自动扩缩（仅 `≤50M` 窄带宽建议固定 `stripe_conns: 1`）。

---

## 推荐配置与常见场景

```yaml
# 客户端可配 stripe_conns: auto
stripe_conns: auto

kcp:
  mode: brutal
  auto_tune: true         # 默认开启，自动适应昼夜波动
  auto_fec: true          # 默认开启，按丢包动态调节冗余
  bandwidth_mbps: 250     # 初始提示值
  max_bandwidth_mbps: 500 # 替换为真实端口/出口上限（200 / 300 / 1000 / 2500）
  # 可选非对称下行/上行上限（分别受 max_bandwidth_mbps 钳制并分方向与对端协商）：
  # max_down_bandwidth_mbps: 1000
  # max_up_bandwidth_mbps: 100
```

> 客户端会自动将历史 FEC 与时段速率先验保存在 `fec-memory.json`（Linux root systemd 默认 `/var/lib/kcp-over-tcp/fec-memory.json`）；如需关闭持久化，可设置 `kcp.fec_memory_path: "none"`。

| 场景 | `bandwidth_mbps` | `max_bandwidth_mbps` | `stripe_conns` / 附加建议 |
| :--- | :---: | :---: | :--- |
| **通用 / 默认** | `250` | 实际端口上限 | `auto`，`auto_fec: true` |
| **20M–50M 小带宽 / 按流量计费** | `15–35` | `20–50` | `1`；建议 `sndwnd/rcvwnd: 1024`、`brutal_burst_kb: 16`、`brutal_max_loss: 0.30`；严格按流量计费可设 `data_shards: 0` 与 `parity_shards: 0` 关闭 FEC |
| **200M–300M 端口** | `200` | `200` 或 `300` | `auto`，`auto_fec: true` |
| **1G / 2.5G 大口子** | `250–600` | `1000` 或 `2500` | `auto`，`auto_fec: true`，`sndwnd/rcvwnd: 8192` |
| **非对称家宽（客户端）** | `250` | `max_down: 1000`、`max_up: 60–100` | 建议写在多节点客户端顶层（`max_up` 略高于实际物理上行即可，如 50M 上行设 `60`），自动按方向对所有节点取 `min(全局, 节点)` 且不影响满速下行 |

---

## 省流测速脚本（`scripts/bench-bandwidth.sh`）

[scripts/bench-bandwidth.sh](../scripts/bench-bandwidth.sh) 随 Linux 发布包提供（部署服务端时也可直接传 `--auto-bandwidth` 自动调用），默认采用低流量探针，适合按流量计费和小带宽 VPS：

```bash
# 1. VPS 服务端：测量真实持续上行并给出推荐参数（≤60M 约 ~3 MiB，大口子约 ~43 MiB）
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500
#    也可通过 deploy.sh 调用：./scripts/deploy.sh bench server --fec 10/3

# 2. 客户端只读探测：测链路 RTT/丢包与单线程 HTTPS 下载速率（默认 ~4 MiB，不改配置）
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. Linux 客户端自动扫频拐点（早停省流，退出自动还原配置；预设：small | medium | large）
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small
```

---

## 静态模式说明（`auto_tune: false`）

仅当需要固定速率发包时才建议关闭 `auto_tune`。此时实际线速按以下公式计算：

```text
实际线速 (WireRate) = bandwidth_mbps × 实时FEC系数 × 1.08 / (1 - min(实时丢包率, brutal_max_loss))
```

关闭 `auto_tune` 后，请确保 `bandwidth_mbps` 低于整条链路最窄瓶颈（`min(VPS 上行口, 本地宽带下行, 跨境出口)`），否则容易引发尾部丢包与重传风暴。
