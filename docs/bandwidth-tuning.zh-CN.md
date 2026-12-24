# 带宽参数推荐算法、实时自适应调优与昼夜线路指南（`kcp.bandwidth_mbps` / `auto_tune` / `auto_fec`）

[English](bandwidth-tuning.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

## 理解 `kcp.bandwidth_mbps` 与 `kcp.max_bandwidth_mbps`

`bandwidth_mbps` **不是** VPS 在机房本地跑 Speedtest 看到的网卡口子（例如东京机房内网测出 4.5 Gbps）。在当前版本中，两个参数的职责明确分离：

- **`bandwidth_mbps`**：默认开启 `auto_tune: true` 时作为**软初始提示与静态回退目标**（两端建连自动取 `min(服务端, 客户端)`）；仅在关闭 `auto_tune: false` 时作为固定线速补偿目标。
- **`max_bandwidth_mbps`**：`auto_tune` 向上探测时的**硬物理端口上限**（强烈建议两端显式配置真实口子上限，如 `200`、`300`、`1000`、`2500`，避免未配置时默认上探至 `min(2500, max(1000, 2 × bandwidth_mbps))`）。

在静态 Brutal 模式下（`auto_tune: false`），实际发往公网的线路速率由以下公式决定：

```text
实际线速 (WireRate) = bandwidth_mbps × 实时FEC系数 × 1.08 / (1 - min(实时丢包率, brutal_max_loss))
```

- 在开启 `auto_tune: true`（默认）时，`effectiveTargetBps` 直接代表受控线速预算，并由混合拥塞控制状态机根据实时交付速率、RTT 趋势与接收端物理丢包报告动态调整。
- 在默认开启 **自适应 FEC（`kcp.auto_fec: true`）** 的动态多档位模式（兼容 `10/3`、`20/8`、`20/12` 以及 `K=40` 扩展档位）下，`实时FEC系数` 会在丢包 `<1%` 时自动降为 **`1.00×`**（省满 30% 流量与线速），遇持续高随机丢包时最高可动态升至 `60%–95%`（并对 `loss` 与 `ext-loss` 均启用硬限速回滚保护）。
- 整条代理链路存在**三个独立瓶颈**，`max_bandwidth_mbps` 必须对齐其中**最窄**的那一段：

```text
实际瓶颈 (PathBottleneck) = min(VPS上行端口, 本地宽带下行, 跨境骨干/国际出口可用带宽)
```

> **为什么 4.5 Gbps 上行口的 VPS 不能填 `4500`，而建议配 `400`（或 `max_bandwidth_mbps: 1000`）？**
> 机房本地 Speedtest 测出的只是 `VPS上行端口`（到同城测速点的速率），并不代表跨国回到你本地运营商的 `跨境国际出口可用带宽`。如果跨境出口实际只能承载 ~300–500 Mbps 线速，关闭 `auto_tune` 并填 `4500` 会让 KCP+Brutal 以数 Gbps 狂轰跨境边界路由器，瞬间触发 >90% 尾部丢包与严重 RTO 风暴，单线程速度反而**不升反降**。

---

## 昼夜线路变化与实时自适应带宽调优（`kcp.auto_tune`）

跨境线路在白天（低丢包、低 RTT、高出口余量）与晚高峰（重丢包、BGP 绕路 RTT 升高、无缓存硬限速 Policer 突降）差异巨大，**无需每天早晚手动改两次 `bandwidth_mbps`**。默认开启的 `kcp.auto_tune: true` 融合了多套开源拥塞控制算法的核心机制：

| 算法来源 | 在 `kcp-over-tcp` 中的核心机制 | 解决的昼夜痛点 |
| :--- | :--- | :--- |
| **BBRv2 / BBRv3** | `10s` 发送 / `10min` 接收三采样滑窗最大值滤波（`winMaxFilter`，参考 Linux `win_minmax`）、主动 `PROBE_RTT`（`0.5×` 降速探底）、应用受限（app-limited）防降速保护 | 淘汰永久单调不衰减的峰值历史，避免白天峰值污染晚间记忆；小流量/交互场景遇随机丢包不误砍目标带宽 |
| **PCC Vivace + `phaseFate`** | 巡航期丢包过载检测 + **交付速率锚定 `ProbeDown`**（`0.35–0.80×`，直探实际交付 `0.90×`）、降速交付不变性（`>=88%`）与丢包显著缓解检验、升速超额丢包负效用保护 | 白天 500M 切晚间 100M 无缓存硬限速 Policer（RTT 平坦无膨胀）时快速收敛至 ~100M；纯随机 25% 丢包时不误降速 |
| **WebRTC GCC Trendline** | `8` 样本滑窗最小二乘 RTT 斜率估计（`rttTrendEstimator`），与 `PROBE_RTT` 联合判定 | 区分晚高峰 BGP 绕路导致的基线 RTT 跃升（如 `80ms→140ms`，自动 rebase `minSRTT` 并清零旧上限）与持续驻留队列（保持 `minSRTT` 并温和小降 `×0.94`） |
| **IETF Careful Resume + 昼夜记忆** | `fec-memory.json` 按 **6 个 4 小时时段**（`00-04`..`20-24`）做跨天 EWMA 记忆（`12h–7d` 先验）+ 建连初态 **Safe Retreat**（RTT 偏差 `>1.35×+20ms` 或 `<0.5×` 立即回退重启 Startup） | 次日同时段建连直接匹配历史白天/晚高峰先验与 FEC 垫层，且在突发路由切换时避免沿用白天高速盲冲 |
| **空闲防反弹、`ext-loss` 探测回滚与防抖** | `<30s` 短空闲保持当前晚间限速；`≥30s` 长空闲清零旧峰值并以 `0.85×` 目标重启 `bbrStartup`；`K=40` `ext-loss` 升档同样挂接 `fecProbeActive`（BBR 固定线速下高丢包相对降幅 `≥22%` 且保留 `≥75%` 交付即放行，真实回滚重置峰值/巡航滤波并钳制 `probeUp` 单调不反弹）；`ext-down` 增加 `4s` 升档冷却、`2.5s` 步间冷却、`10%` 死区与分层步长 | 网页浏览停顿后不瞬间反弹打爆晚高峰线路；高档位动态 FEC 遇硬限速及时回滚、纯高随机丢包不误回滚，并消除 `1s` 级 `ext-down`↔`ext-loss` 振荡 |
| **带宽利用率 + 高 RTT 感知 `auto-stripe`** | `SRTT ≥ 100ms` 且 `cap ≥ 300 Mbps` 的大流量线路在 `0%` 丢包时保持 `≥3` 管道；`liveRate ≥ 16 Mbps` 且低于 `max_bandwidth_mbps` 利用率 `55%` 时渐进扩管（`+15%` 边际增益检验，无增益立即回退并锁上限 `60s`）；`perPipeBDP`/`senderQueueCap` 仅按活跃会话均分 | 解决跨太平洋高 RTT 优质低丢包线路单 4 元组被卡在 `~50–60 Mbps`、或空闲备用槽位把活跃窗口除以 `8` 的问题 |

### 主流开源拥塞控制算法在“RTT 抬升但未丢包”时的处理对比

| 方案 | 无丢包 RTT 抬升时的核心行为 | 优点 | 对跨境代理/晚高峰的影响 |
| :--- | :--- | :--- | :--- |
| **CUBIC / Reno** | **不因 RTT 抬升降速**（仅响应丢包/ECN），但 RTT 变大导致窗口增长与吞吐（`W/RTT`）按比例变慢 | 不会被延迟抖动或路由绕路误砍速 | 无丢包时不会自发降速，但若发送窗口受限仍会掉速；一旦出现丢包立即大砍 |
| **BBRv1 / BBRv2 / BBRv3** | 主要锚定交付速率 `BtlBw` 与 `RTprop`；无丢包时**不主动因 RTT 抬升砍速**，但在窗口上限（`cwnd_gain × BDP`）触顶后会受 `RTprop` 约束，并周期性 `PROBE_RTT` 刷新基线 | 抗浅队列抖动，区分带宽与排队延迟 | BBRv1 易把缓冲区打满；BBRv2/v3 更克制，但若 `minRTT` 卡在低值未刷新也会限制单流窗口 |
| **Hysteria2 Brutal** | **完全忽略 RTT**，按配置目标速率恒定发包（仅按丢包率补偿 `1/(1-loss)`） | 无丢包 RTT 翻倍（如 `30ms→170ms`）完全零掉速 | 遇真实无缓存拥塞/硬限速时不会自行退避 |
| **PCC Vivace** | 基于效用函数 `U = f(Throughput) - g(RTT_gradient) - h(Loss)`，RTT 持续上升（正斜率）即便无丢包也会温和降速 | 对即将满溢的深队列敏感 | 跨境 BGP 路由抖动或非对称回程导致 RTT 升高时容易误判降速 |
| **Copa / Vegas / LEDBAT** | 显式以排队延迟 `d = RTT - minRTT` 为信号（如 Copa `target_rate ∝ 1/(δ·d)`）；**即便 0% 丢包也主动压低速率** | 低延迟、交互体验极佳，几乎无 Bufferbloat | 对跨境共享队列、晚高峰 QoS 抬高或绕路基线极度敏感，易把速度压死到地板 |
| **WebRTC GCC** | 仅在**延迟梯度持续为正**（`Trendline > threshold`）时进入 `DECREASE`；平坦高 RTT 回到 `HOLD/INCREASE` | 区分“正在堆积”与“稳态高 RTT” | 仍可能受短期斜率噪声影响在无丢包抖动下短暂降速 |
| **`kcp-over-tcp` `auto_tune`** | 当无丢包/低残余丢包时：**`auto_fec` 回落**仍按严格无丢包判定（`retrans < 1%`、`lossEWMA < 1.5%`、非 RTO 主导且新鲜对端 OOB 丢包 `<2%`）；**降速免疫（`losslessRate`）**放宽至残余 KCP 丢包 `< 3%`、非 RTO 主导且新鲜对端 OOB 丢包 `< 15%`，同时发送窗口钳制阈值放宽至 `lossEWMA >= 4%`（否则 `refSRTT` 最高放开至 `500ms`，不再锁死 `2×minSRTT`），不触发 `queue-bloat`/`rtt-bloat`/`standing-queue` 降速并允许 `probeUp` 凭交付增长继续提速；若平坦高 RTT 持续 `4s` 主动 `probeRTT`（或 Drain 超 `3s` 触发 `drain-rtt-rebase`）刷新基线 | 兼顾 Brutal 的“无丢包不掉速”与 BBRv3/GCC 的拥塞收敛能力，同时避免晚高峰少量残余丢包（如 `1%–1.7%`）误触发降速螺旋 | 晚高峰无丢包或轻度 FEC 覆盖丢包下 RTT 从 `27ms` 升到 `174ms` 仍保持满 BDP 单流速度；仅在真正伴随丢包或严重失速（`<floorBps`）时才退避 |

### 与主流方案在昼夜跨境链路下的对比

| 方案 | 晚间平坦 RTT 硬限速 Policer | 纯随机高丢包（如 25%） | 昼夜 BGP RTT 跃升（80→140ms） | 跨时段冷启动速度 |
| :--- | :---: | :---: | :---: | :---: |
| **传统 CUBIC / Reno** | 易降速但恢复极慢 | 严重吞吐雪崩（`1/√p`） | 慢收敛 | 每次从慢启动重爬 |
| **Hysteria2 静态 Brutal** | 需手动早晚改带宽，否则雪崩 | 满速抗丢包 | 不感知 | 立即按固定值发送 |
| **标准 QUIC-BBRv1/v3** | v1 易过冲；v3 更稳但偏保守 | 高随机丢包仍偏保守 | 依赖周期 `PROBE_RTT` | 无跨天昼夜先验 |
| **`kcp-over-tcp` `auto_tune`（混合方案）** | 交付锚定 `ProbeDown` 快速收敛 | 区分随机丢包，保持目标不误杀 | `Trendline + PROBE_RTT` 4s 快速判定 | 6 时段昼夜记忆 + Safe Retreat |

### 昼夜波动大 VPS 的推荐配置

```yaml
kcp:
  mode: brutal
  auto_tune: true         # 默认开启，昼夜自动收敛
  auto_fec: true          # 默认开启，按物理丢包动态调节 0%–95% FEC
  bandwidth_mbps: 250     # 初始提示值（无需早晚手动修改）
  max_bandwidth_mbps: 500 # 填你的真实端口/出口硬上限（如 200 / 300 / 500 / 1000）
```

> 仍建议在首次部署时跑一次 `./scripts/bench-bandwidth.sh server` 获取真实的 `max_bandwidth_mbps` 上限；日常昼夜波动交给 `auto_tune`、`auto_fec` 与 `~/.cache/kcp-over-tcp/fec-memory.json`（Linux root systemd 默认 `/var/lib/kcp-over-tcp/fec-memory.json`）自动维护即可。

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

> **服务端与客户端分工原则**：**服务端**按该 VPS 自身的合理上限配置（`min(VPS上行, 跨境出口)`），**客户端**按本地宽带下行（或保持默认 `250`）配置；两端建连时会自动通过加密控制帧取 `min(服务端, 客户端)` 生效，无需两端手动反复对齐。同时建议在两端显式配置 **`max_bandwidth_mbps`**（如 `200`、`300`、`1000`、`2500`）以给 `auto_tune` 设定真实端口硬上限，避免未配置时默认上探至 `min(2500, max(1000, 2 × bandwidth_mbps))`；开启默认 `auto_tune: true` 后无需按昼夜时段手动调整 `bandwidth_mbps`。
