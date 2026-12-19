# 性能基准测试（`kcp-over-tcp` 对比直连 TCP+TLS）

[English](benchmarks.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

以下所有基准测试均为**纯单线程（`1-stream`）** HTTPS 下载实测，统一开启 TLS 1.3 伪装、`aes-128-gcm`、`FEC 10/3` + `auto_fec: true`、`mode: brutal` + `auto_tune: true`，直接对比**直连 TCP+TLS**。

---

## 受控 `netns` 单核单线程对比（服务端固定 `GOMAXPROCS=1`）

在 `x86_64` 主机上通过 `veth` + `tc netem` 模拟不同延迟与丢包场景：

| 场景（单线程 `1-stream`，服务端 1 核） | 直连 TCP+TLS | `kcp-over-tcp` `fastcgo`（`aes-128-gcm`） | `kcp-over-tcp` `static`（`aes-128-gcm`） |
| :--- | ---: | ---: | ---: |
| **40ms RTT，0% 丢包，`1000M`**（`stripe: 3`，12s） | `86.85 MB/s` | **`121.53 MB/s`**（`1.4×`）<br>CPU `47.5%`（`24.5u/23.0s`），RSS `73.5M / 91.9M` | **`93.49 MB/s`**（`1.1×`）<br>CPU `26.5%`（`13.9u/12.6s`），RSS `57.9M / 76.2M` |
| **40ms RTT，10% 丢包，`600M`**（`stripe: 3`，12s） | `0.10 MB/s` | **`73.13 MB/s`**（**`731×`**）<br>CPU `33.4%`（`18.0u/15.4s`），FEC 恢复 `27,063` | — |
| **160ms RTT，双向 15% 丢包，`600M`**（`stripe: 3`，12s） | `0.01 MB/s` | **`24.96 MB/s`**（**`2,496×`**）<br>CPU `14.4%`（`9.1u/5.2s`），FEC 恢复 `15,433` | — |
| **180ms RTT，0% 丢包，`600M→1000M`**（256 MiB，`stripe: 1`） | `17.45 MB/s` | **`33.87 MB/s`**（**`1.9×`**）<br>CPU `10.0%`（`5.2u/4.7s`，`7.93s`） | — |

> **生产模式 `PACKET_QDISC_BYPASS` 极限测试（无 `tc`，`GOMAXPROCS=1`，`aes-128-gcm`）**：单核持续净吞吐达 **`124.94 MB/s`（`1.00 Gbps`）**，CPU 仅 `56.0%`（`usr 21.0%`、`sys 35.0%`），全程 `0` 丢包、`0` 重连。

---

## 现网公网单线程实测（`1-stream` HTTPS）

### 1. 7 台现网 VPS IPv4 隧道单线程对比（32 MiB HTTPS，`aes-128-gcm`）

| 匿名节点（单线程 `1-stream`，32 MiB） | 直连 TCP+TLS（CF / 欧洲源） | `kcp-over-tcp` Cloudflare 32 MiB | `kcp-over-tcp` 欧洲源 32 MiB | 对比直连倍率（CF / 欧洲源） |
| :--- | :---: | ---: | ---: | :---: |
| **美国节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`28.72 MB/s`**（`1.17s`） | **`7.00 MB/s`**（`4.79s`） | **`22.1×`** / **`407×`** |
| **香港节点 C**（`200M`，2 vCPU，`stripe: 1`） | `1.30` / `0.02 MB/s` | **`17.36 MB/s`**（`1.93s`） | **`5.25 MB/s`**（`6.39s`） | **`13.4×`** / **`306×`** |
| **香港节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`15.65 MB/s`**（`2.14s`） | **`7.43 MB/s`**（`4.51s`） | **`12.1×`** / **`432×`** |
| **日本节点 B**（`1000M`，2 vCPU，10% 丢包，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`11.24 MB/s`**（`2.98s`） | **`7.11 MB/s`**（`4.72s`） | **`8.7×`** / **`414×`** |
| **日本节点 A**（`1000M`，1 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`9.82 MB/s`**（`3.42s`） | **`3.45 MB/s`**（`9.72s`） | **`7.6×`** / **`201×`** |
| **香港节点 B**（`250M`，2 vCPU，`stripe: 3`） | `1.30` / `0.02 MB/s` | **`8.03 MB/s`**（`4.18s`） | **`3.66 MB/s`**（`9.17s`） | **`6.2×`** / **`213×`** |
| **美国节点 B**（`200M`，1 vCPU，`static`，`stripe: 1`） | `1.30` / `0.02 MB/s` | **`6.78 MB/s`**（`4.95s`） | **`6.24 MB/s`**（`5.38s`） | **`5.2×`** / **`363×`** |

- **7 节点 Linux 客户端网关内存占用**（14 个 VLESS/HTTP 监听端口共享单个 `RawLink` + `ClientMux`）：常驻 RSS 仅 **`100.9 MiB`**。

### 2. 原生 IPv6 隧道单线程实测（25 MB HTTPS，`aes-128-gcm`，`stripe: 3`，`FEC 10/3`）

| IPv6 线路（单线程 `1-stream`，25 MB） | 链路 RTT | `kcp-over-tcp`（IPv6 隧道） | 实测说明 |
| :--- | :---: | ---: | :--- |
| **家庭宽带 IPv6 → 日本节点 B** | `~351ms` | **`5.83 MB/s`**（`4.29s`） | 自动 Netlink NDP（`fe80::1`），双栈出口验证通过 |
| **日本节点 B IPv6 → 香港节点 B IPv6** | `~46ms` | **`13.06 MB/s`**（`1.91s`） | 自动 Netlink NDP + `ip6tables` 自动防 RST |

---

## 零分配热路径微基准（1350B 载荷，`x86_64`）

| 测试项 | 耗时 | 内存分配 |
| :--- | :---: | :---: |
| `BenchmarkBuildDataFrame`（Eth+IP+TCP + 64-bit 校验和） | **`114.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkParseFrame`（零拷贝原始解析 + VLAN） | **`112.6 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTCPChecksum64`（1460B） | **`103.4 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkTLSSession`（`aes-128-gcm` 原地解密） | **`469.3 ns/op`** | `0 B/op`, `0 allocs/op` |
| `BenchmarkFastCGO`（对比标准 CGO `25.80 ns/op`） | **`3.17 ns/op`**（提速 `8.1×`） | `0 B/op`, `0 allocs/op` |
