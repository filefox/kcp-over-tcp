# 带宽参数推荐算法与调优指南（`kcp.bandwidth_mbps` & `auto_fec`）

[English](bandwidth-tuning.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

## 理解 `kcp.bandwidth_mbps`

`bandwidth_mbps` **不是** VPS 在机房本地跑 Speedtest 看到的网卡口子（例如东京机房内网测出 4.5 Gbps），而是输入给 Brutal 丢包补偿器的**目标有效吞吐（Goodput）**。实际发往公网的线路速率由以下公式决定：

```text
实际线速 (WireRate) = bandwidth_mbps × 实时FEC系数 × 1.08 / (1 - min(实时丢包率, brutal_max_loss))
```

- 在默认开启 **自适应 FEC（`kcp.auto_fec: true`）** 的 `10/3` 配置下，`实时FEC系数` 会在丢包 `<1%` 时自动降为 **`1.00×`**（省满 30% 流量与线速），遇丢包 `≥14%` 时 250ms 内瞬时拉回 **`1.30×`** 满额保护。
- 整条代理链路存在**三个独立瓶颈**，`bandwidth_mbps` 必须对齐其中**最窄**的那一段：

```text
实际瓶颈 (PathBottleneck) = min(VPS上行端口, 本地宽带下行, 跨境骨干/国际出口可用带宽)
```

> **为什么 4.5 Gbps 上行口的 VPS 不能填 `4500`，而建议配 `400`？**
> 机房本地 Speedtest 测出的只是 `VPS上行端口`（到同城测速点的速率），并不代表跨国回到你本地运营商的 `跨境国际出口可用带宽`。如果跨境出口实际只能承载 ~300–500 Mbps 线速，填 `4500` 会让 KCP+Brutal 以数 Gbps 狂轰跨境边界路由器，瞬间触发 >90% 尾部丢包与严重 RTO 风暴，单线程速度反而**不升反降**。

---

## 一键省流带宽测速与推荐脚本（`scripts/bench-bandwidth.sh`）

[scripts/bench-bandwidth.sh](../scripts/bench-bandwidth.sh) 已随 Linux 发布包一同打包，并直接集成在 `deploy.sh` 中。默认采用极低流量探针（**不主动跑消耗 200–400 MiB 的 Ookla speedtest**），对按流量计费机器与 20M 小带宽机器友好：

```bash
# 1. 在 VPS 服务端运行（≤60M 小口仅消耗 ~3 MiB；>60M 大口自动消突发并测稳态，共 ~43 MiB）：
#    实测 VPS 真实持续上行端口并直接输出推荐的 bandwidth_mbps、stripe_conns、burst 与部署命令
./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500
# 也可通过 deploy.sh 调用（或部署服务端时直接加 --auto-bandwidth）：
./scripts/deploy.sh bench server --fec 10/3
# 若检测到突发/稳态双向波动 ≥ 2.0×，可用详细模式复核（严格按流量计费机器可跳过）：
./scripts/bench-bandwidth.sh server --detailed --fec 10/3

# 2. 在客户端只读测速（默认仅 ~4 MiB，不修改配置）：实测链路 RTT/丢包 与 纯单线程（1-Stream）HTTPS 下载速度
./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

# 3. 在 Linux 客户端自动探测拐点（默认 4 MiB/档，到达拐点或下降立即早停省流，退出自动还原配置）：
#    内置三档预设：--preset small (10,14,18,24) | medium (60,110,160,220) | large (200,350,500,700)
sudo ./scripts/bench-bandwidth.sh sweep \
  --config /etc/kcp-over-tcp/client.yaml \
  --proxy socks5h://127.0.0.1:1080 \
  --preset small   # 20M 小带宽用 small (~12-16 MiB 总流量)；1G 大口用 --preset large --size-mb 6
```

---

## 三步算出你的机器应该配多少

1. **懒人免算（推荐默认）**：
   直接不填或保持默认 **`250`**（`deploy.sh` 与 `install-windows.ps1` 均已内置默认 `--bandwidth 250`、`--stripe 3`，**不强制要求选择**）。客户端与服务端建连后会自动按 IP 协商 `min(服务端, 客户端)`，且内置过载自保护。
2. **小带宽 / 硬限速 VPS（`VPS上行端口 ≤ 350 Mbps`，如 20M / 200M / 300M 端口）**：
   先在 VPS 运行 `./scripts/bench-bandwidth.sh server` 确认真实持续**上行（Upload）**速率，再按公式估算：
   ```text
   推荐 bandwidth_mbps ≈ min(VPS持续上行, 本地宽带下行) × K
   ```
   - **20M–50M 小带宽 + 重丢包 / 按流量计费 VPS**：取 `K = 0.65 ~ 0.75`（例如 **20M 端口** + `FEC 10/3` → 配 **`12 – 14`**），同时建议设 **`stripe_conns: 1`**（避免多管道在 20M 窄口上争抢加剧重传）、**`brutal_max_loss: 0.30`**、**`brutal_burst_kb: 16`**、`sndwnd/rcvwnd: 1024`。保持 `auto_fec: true`（默认）即可在低丢包时自动降到 `10/0` 省流；严格按流量计费也可直接关闭 FEC（`0/0`）。
   - **200M–300M 高丢包 + `FEC 10/3`**：取 `K = 0.70 ~ 0.80`（例如 200M 硬限速 → **`140`**，285M 上行口 → **`200–220`**）。
   - **200M–300M 低丢包优质线路 或 关闭 FEC**：取 `K = 0.85 ~ 0.95`（例如 200M 优质口 → **`180–200`** + `stripe_conns: 1`；312M 上行口 → **`300`**）。
3. **大口子 VPS（`VPS上行端口 > 350 Mbps`，瓶颈在跨境国际出口）**：
   `bench-bandwidth.sh server` 会按稳态速率的 `~90%` 给出服务端上限（与 `sweep` 高值对齐，无需临时改服务端），客户端直接跑 `sweep` 1 分钟即可自动早停并锁定精准跨境拐点。

| 常见机器场景 | VPS 实测上行口 | 推荐 `bandwidth_mbps` | 推荐 `stripe_conns` / 备注 |
| :--- | :---: | :---: | :--- |
| **默认 / 懒得测** | 任意 | **`250`**（默认，自动协商） | `3`（默认开启 `auto_fec`） |
| **20M–50M 小带宽（重丢包 / 按流量计费）** | `20 – 50 Mbps` | **`12 – 35`**（20M 配 **`14`**） | **`1`**（`wnd: 1024`, `burst: 16`, `max_loss: 0.30`, `auto_fec: true`） |
| **200M 硬限速端口（高丢包 / 低丢包）** | `200 Mbps` | **`140`**（高丢包）/ **`180–200`**（低丢包） | `3`（高丢包）/ `1`（低丢包） |
| **300M 端口（高丢包 / 非对称口）** | `280 – 312 Mbps` | **`200 – 300`** | `3` |
| **1G / 10G 大口（晚高峰重丢包线路）** | `≥ 1000 Mbps` | **`300 – 450`** | `3` |
| **1G / 10G 大口（跨境余量充足线路）** | `≥ 1000 Mbps` | **`500 – 700`** | `3` |

> **服务端与客户端分工原则**：**服务端**按该 VPS 自身的合理上限配置（`min(VPS上行, 跨境出口)`），**客户端**按本地宽带下行（或保持默认 `250`）配置；两端建连时会自动通过加密控制帧取 `min(服务端, 客户端)` 生效，无需两端手动反复对齐。同时建议在两端显式配置 **`max_bandwidth_mbps`**（如 `200`、`300`、`1000`、`2500`）以给 `auto_tune` 设定真实端口硬上限，避免未配置时默认上探至 `min(2500, max(1000, 2 × bandwidth_mbps))`。
