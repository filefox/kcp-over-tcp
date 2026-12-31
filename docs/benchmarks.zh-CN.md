# 性能基准测试（`v3.0.0` 对比 `v2.1.2` 与直连 TCP+TLS）

[English](benchmarks.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

以下均为**单线程（`1-stream`）** HTTP/HTTPS 实测（`x86_64` Debian 13、`Intel Core i7-1280P`，`performance` 调频且开启 Turbo Boost `no_turbo=0`，`CGO_ENABLED=0` 静态二进制，`cipher: auto` 协商 `aes-128-gcm`，后量子混合 **`X25519MLKEM768`** 伪装，`mtu=1350`，`mode: brutal`，`auto_tune: true`，`auto_fec: true`）。受控 `netns` 采用 3 跳 `client ↔ router ↔ server` 拓扑（`tc netem` 挂载于路由器双出口，避免 `AF_PACKET` `PACKET_QDISC_BYPASS` 绕过限速）。

---

## 1. 受控 3 跳 `netns`：`v3.0.0` vs `v2.1.2`

| 场景（`1-stream`，`bw=100`，`CGO_ENABLED=0`） | `v3.0.0` | `v2.1.2` | 变化 / 说明 |
| :--- | :---: | :---: | :--- |
| **`0 ms`, `0%` 不限速峰值**（`64 MiB`，直连 veth） | `770.6 Mbit/s`（`48.7 MiB` RSS） | `774.0 Mbit/s`（`43.5 MiB` RSS） | 持平（约 `-0.4%`） |
| **`100M / 60 ms`, `0%`**（`TUN` 对比 `SOCKS5`，`16 MiB`） | `54.1 Mbit/s`（`51.6 MiB` RSS） | `65.1 Mbit/s`（`43.5 MiB` RSS） | 内置 gVisor TUN 免独立 Clash 进程 |
| **`100M / 120 ms`, `0%` 丢包**（`16 MiB`） | **`61.5 Mbit/s`**（`61.0 MiB` RSS） | `55.3 Mbit/s`（`53.9 MiB` RSS） | **`+11.2%`** |
| **`100M / 120 ms`, `10%` 丢包**（`16 MiB`） | **`49.8 Mbit/s`**（`67.1 MiB` RSS） | `39.5 Mbit/s`（`59.9 MiB` RSS） | **`+26.1%`** |
| **`100M / 120 ms`, `20%` 丢包**（`16 MiB`） | **`47.5 Mbit/s`**（`63.1 MiB` RSS） | `39.4 Mbit/s`（`55.7 MiB` RSS） | **`+20.6%`** |
| **UDP 50 pps 抖动**（`120 ms / 10%` 丢包，250 包） | **`p50=122.0 ms`, `p99=126.9 ms`**（`234/250`） | `p50=163.6 ms`, `p99=506.8 ms`（`250/250`） | **P99 尾延迟降低 `4.0×`**（原生零阻塞 Datagram vs `CmdUDP`） |
| **大小包分流**（`≤800B 30ms/0%`、`>800B 160ms/12%`，`16 MiB` 冷启动） | `18.4 Mbit/s`（`46.8 MiB` RSS） | `38.9 Mbit/s`（`53.6 MiB` RSS） | 短时冷启动窗口触发包长桶探测收敛 |

---

## 2. 现网公网实测（`v3.0.0` Fake-TCP & `udp-h3masq` 对比 `v2.1.2` 与直连 TCP+TLS）

两台灰度节点运行 **`v3.0.0` 静态版（`CGO_ENABLED=0`）**，监听 `:443`（`share_port: true` 与 Caddy 共存）与 `:40443`（Fake-TCP + UDP/H3 伪装；UDP 自动跳过 Caddy 占用的 `:443` 并绑定 `:40443`）。现网 **`v2.1.2`** 网关（`:20814` 与 `:20818`）零修改透明互通（`HTTP 204`）。全部测试在直连 WAN（`no_turbo=0`）下按单线程（`1-stream`）采集 `CF 50 MiB`（`52,428,800 B`）与 `10× 64 KiB`。

- **直连 TCP+TLS 基线（无代理）**：`CF 50 MiB` **`3.96 s`（`13.24 MB/s` / `105.9 Mbit/s`）**，`10× 64 KiB` **`p50=832 ms` / `avg=776 ms`**

| 匿名节点 | 传输层 / 版本 | `CF 50 MiB`（耗时 / 速率） | `10× 64 KiB`（`p50 / avg`） | 客户端 CPU（`ticks`）/ RSS |
| :--- | :--- | :---: | :---: | :---: |
| **日本节点 C**（`1000M`，晚高峰拥塞） | `v2.1.2` Fake-TCP | `24.77 s`（`2.12 MB/s`） | `811 / 1004 ms` | `79` / `57.2 MiB` |
| **日本节点 C**（`1000M`，晚高峰拥塞） | **`v3.0.0` Fake-TCP**（`pq=true`） | **`22.64 s`（`2.32 MB/s`）** | `893 / 1099 ms` | **`72`** / `51.6 MiB` |
| **日本节点 C**（`1000M`，晚高峰拥塞） | **`v3.0.0` `udp-h3masq`**（Tier-2，`pq=true`） | `22.91 s`（`2.29 MB/s`） | **`627 / 618 ms`** | `85` / **`39.9 MiB`** |
| **香港节点 A**（`1000M`，大小包分流\*） | `v2.1.2` Fake-TCP | **`1.66 s`（`31.52 MB/s` / `2.4×` 直连）** | `470 / 475 ms` | `28` / `56.5 MiB` |
| **香港节点 A**（`1000M`，大小包分流\*） | **`v3.0.0` Fake-TCP**（`pq=true`） | **`2.66 s`（`19.68 MB/s` / `1.5×` 直连）** | `473 / 473 ms` | `33` / `65.7 MiB` |
| **香港节点 A**（`1000M`，大小包分流\*） | **`v3.0.0` `udp-h3masq`**（Tier-2，`pq=true`） | `3.94 s`（`13.32 MB/s` / `1.0×` 直连） | **`435 / 437 ms`（快 `1.9×`）** | `42` / `65.6 MiB` |

*\* 香港节点 A 为大小包分流线路（ICMP/SYN 走 ~28–38 ms CN2 回程，大包 TCP 数据走 ~140–184 ms NTT + 原始丢包）。*

**多端点信道感知负载均衡（`/status.json`，现网）**：`routing.balancer: "auto"` 无锁实时评分（`日本节点 C`：`transport=udp-h3masq`、`tier=2`、`healthy_slots=4`、`srtt_ms=209`、`loss_pct=3.75%`、`adaptive_mtu=1350`、**`score=243.2`** 自动选中；`香港节点 A`：冷启动 `healthy_slots=0`、`score=1000000`；`auth_drops=0`）。

---

## 3. 抓包伪装性审计（`tshark 4.4.19`）

| 传输层 / 场景 | 审计指纹 | `tshark 4.4.19` 协议栈解析结果 | 畸形包 |
| :--- | :--- | :--- | :---: |
| **Tier-1 Fake-TCP**（`netns`） | `chrome`（`Chrome 155`）、`firefox`（`Firefox 148`）、`safari`（`Safari 26.3`） | 完整 TLS 1.3 `ClientHello`（`X25519MLKEM768` `0x11ec` + `x25519` `0x001d`、GREASE、`ECH` `0xfe0d`、`ALPS` `0x44cd`、`trust_anchors` `0xca34`、`ALPN=h2,http/1.1`、`SNI=www.microsoft.com`）、`ServerHello` `0x11ec`、`rst_count=0` | **`0`** |
| **Tier-2 `udp-h3masq`**（`netns`） | `chrome`（`QUICChrome_146`）、`firefox`（`Firefox 148`）、`safari`（`Safari 26.3`） | 自动解密 RFC 9001 Client Initial（`PING`+`CRYPTO`+`PADDING`、`ALPN=h3`、`X25519MLKEM768`、QTP `0x3127`/`0x3128="10AF"`/`0x0011` GREASE/`0x0020=65536`/GREASE）与 Server Initial（`ACK`+`CRYPTO` `ServerHello 0x11ec`）+ 2 条 Handshake；AES-128-ECB HP 1-RTT 首字节均匀覆盖 **`64/64`**（`0x40..0x7F`）；未认证探测包准确转发至 `masquerade_addr`（`MASQ:` 回显成功） | **`0`** |
| **Tier-3 `xhttp`**（`netns`） | Go TLS 1.3 / `h2` | `139` 包，`ClientHello` `SNI=www.microsoft.com`、`ALPN=h2,http/1.1`、`X25519MLKEM768`（`4588`）+ `secp384r1`（`24`），`ServerHello` `4588` | **`0`** |
| **现网公网**（日本节点 C，`:40443`） | `Fake-TCP`（`24,948` 包）与 `udp-h3masq`（`35,180` 包） | 现网 `udp-h3masq` Initial（`4/4`）均被自动解密为 `QUIC v1 0x00000001`、`www.microsoft.com`、`h3`、`4588,29` | **`0`** |

---

## 4. 兼容性、自治 E2E 与全平台构建体积（`v3.0.0`）

- **前向兼容门禁**：`v3.0.0` 服务端 ↔ `v2.1.2` 客户端在 `netns` 通过 `TCP 4 MiB`、`HTTP`、`SOCKS5 UDP ASSOCIATE` 验证，现网网关 `:20814` 与 `:20818` 均返回 `HTTP 204`。
- **Linux 自治 E2E（`netns`）**：真实 `/dev/net/tun`（`tun_tcp`、`tun_udp`、FakeIP `198.18.0.3`、路由与网卡完全回收）与真实 Linux `TProxy`（`tproxy_tcp`、`tproxy_udp`、`inet kot_tproxy` 与 `ip rule` 完全回收）全部通过。
- **Windows 10 虚拟机验证（`Npcap`）**：验证 `--version`、`mixed`、`--system-proxy`（`ProxyEnable` `0 → 1`）、`udp-h3masq` 与 Fake-TCP `2 MiB` 传输及 `install-windows.ps1` 语法解析（`0` 错误）。
- **二进制体积（`CGO_ENABLED=0`，`-s -w` 去符号）**：

| 目标平台 | 编译 Profile | 体积 |
| :--- | :--- | :---: |
| `linux/amd64` | 完整版（含 gVisor TUN） | `15.6 MiB`（`16.37 MB`） |
| `linux/amd64` | `lite`（`-tags lite`，保留 TProxy） | `13.3 MiB`（`13.98 MB`） |
| `linux/arm64` | 完整版 / `lite` | `13.7 / 11.4 MiB` |
| `linux/armv7` / `mipsle` | `lite`（`mipsle` `softfloat`） | `11.8 / 13.5 MiB` |
| `windows/amd64` | 完整版 | `15.8 MiB`（`16.57 MB`） |
| `darwin/amd64` / `arm64` | 完整版 | `15.7 / 13.8 MiB` |
