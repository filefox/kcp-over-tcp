# Clash / OpenClash 集成与防火墙 `RST` 抑制

[English](clash-and-firewall.md) | **简体中文** | [← 返回 README](../README.zh-CN.md)

---

## Windows 与 macOS 桌面端 Clash 订阅地址（Clash Verge Rev / Mihomo Party / FlClash）

通过 `install-windows.ps1`（或 [configs/client.windows-clash.example.yaml](../configs/client.windows-clash.example.yaml)）以及 macOS 版 `sudo ./install-macos.sh`（已在 Apple Silicon 真机实测验证；见 [configs/client.macos-clash.example.yaml](../configs/client.macos-clash.example.yaml)）启动后，本机会自动提供三个 Clash 订阅地址：

| 本地地址 | 适用场景 |
| :--- | :--- |
| `http://127.0.0.1:18080/clash.yaml` | **独立完整订阅** — 直接粘贴到 Clash Verge Rev / Mihomo Party / FlClash 一键导入（已自动生成 `proxy-groups` 及所有服务端 IP 的防回环 `DIRECT` 规则，完全兼容 TUN 模式） |
| `http://127.0.0.1:18080/merge.yaml` | **合并到现有订阅** — 粘贴到 Clash Verge Rev / Mihomo Party 的 Merge/全局覆写中，将 FakeTCP 节点和防回环规则安全并入已有订阅 |
| `http://127.0.0.1:18080/proxies.yaml` | **纯 `proxy-providers` 节点源** — 供 OpenClash 或自定义 Mihomo 配置引用 |
| `http://127.0.0.1:18080/status.json` | **实时 JSON 遥测** — 输出当前生效传输层（`faketcp`/`udp-h3masq`/`xhttp`）、活跃端口、自适应 MTU、原生 UDP 状态、FEC、速率以及 v3.0.0 `routing` / 负载均衡评分 |

---

## OpenClash / Mihomo 局域网网关集成

多节点局域网网关完整示例见 [configs/client.clash-multi.example.yaml](../configs/client.clash-multi.example.yaml)。

### 方式 A：`proxy-providers` 订阅集成（推荐）

在 `client.yaml` 开启 `clash_provider` 后，在 OpenClash / Mihomo 中添加：

```yaml
proxy-providers:
  kcp-faketcp:
    type: http
    url: "http://192.168.1.4:18080/proxies.yaml"
    interval: 3600
    path: ./proxy_providers/kcp-faketcp.yaml
    health-check:
      enable: true
      url: http://www.gstatic.com/generate_204
      interval: 300
```

### 方式 B：直连节点或 `dialer-proxy` 链式加速

```yaml
proxies:
  - name: "kcp-faketcp-vless"
    type: vless
    server: 192.168.1.4
    port: 10811
    uuid: "11111111-2222-3333-4444-555555555555"
    udp: true
    tls: false
    network: tcp

  # 可选：通过 FakeTCP 隧道链式加速任意已有落地节点
  - name: "landing-via-kcp"
    type: vless
    server: landing.example.com
    port: 443
    uuid: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    udp: true
    dialer-proxy: "kcp-faketcp-vless"
```

---

## 多节点独立本地 HTTP/HTTPS 代理入站

在 `endpoints` 中可为每个远端节点配置独立的本地 HTTP/HTTPS（支持 `CONNECT` 隧道与可选 Basic 认证）监听端口，供需要按节点区分代理出口的本地工具或插件直接使用：

```yaml
endpoints:
  - name: "node-a"
    server_addr: "203.0.113.10:40443"
    http:
      listen: "127.0.0.1:10821"
  - name: "node-b"
    server_addr: "203.0.113.11:40443"
    http:
      listen: "127.0.0.1:10822"
```

- 可与同一节点的 `vless`、`socks5`、`forward` 入站并存（不同入站使用不同端口，启动校验会自动拦截端口冲突）。
- 在多节点配置中，若顶层配置了 `http.username` / `http.password`，各节点未单独指定认证时将自动继承。
- `install-windows.ps1` 默认按 `-HTTPBasePort 10821` 递增为每个节点分配本地 HTTP 代理端口（传 `-HTTPBasePort 0` 可关闭）。
- `deploy.sh client` 支持通过 `--http-port <port>` 开启 `127.0.0.1:<port>` 本地 HTTP 代理入站。

---

## 防火墙与内核 `RST` 抑制

> **无特权模式免防火墙说明（`v3.0.0`）**：当使用 `transport: udp` / `xhttp` 或 `transports: ["udp", "xhttp"]` 时，以及 `auto` 模式在无 root / 无 Npcap / 无防火墙权限环境下自动降级至 `udp-h3masq` / `xhttp` 时，**完全无需宿主机防火墙规则、无需 root/管理员权限、无需安装 Npcap**。

仅在使用 **Fake-TCP 传输** 时，由于 `kot` 在操作系统协议栈之下直接收发原始 TCP 帧，宿主机防火墙**必须**拦截入站 Fake-TCP 数据包，避免内核协议栈回发 `RST`（**Windows 若加载了动态 `WinDivert.dll` 则由驱动直接拦 `RST`，免配 `netsh` 与防火墙**）。

程序**默认内置自动防火墙**（`--auto-firewall=true --firewall-backend=auto`），启动时自动探测并幂等下发防 `RST` 规则（Linux 下优先 `nftables`，失败自动回退 `iptables`/`ip6tables`；`iptables` 采用 `-C || -I` 防重复），并在收到 `SIGINT`/`SIGTERM` 优雅退出时自动清理；传 `--auto-firewall=false` 可手动关闭。`listen_ports` / `server_ports` 中的大端口区间（如 `"40000-45000"`）会合并编译为 O(1) 单条区间规则（`40000-45000` / `40000:45000`）。

> **自治透明代理（`v3.0.0`）**：Linux `tproxy.enabled: true` 使用独立 `inet kot_tproxy` nftables 表（含 `fib daddr type local return` 与透明回包 `SO_MARK` 旁路），绝不干扰 `kot` 或 `kot_share`，优雅退出时自动销毁表与策略路由；内置 `tun` 使用 `fwmark` 策略路由（`table 2022`）并自动清理。

Linux `share_port` 在 `nftables` 模式下结合内核态 `hijack_v4` / `hijack_v6` 动态超时集合（`5m` 自动续期，并在 `SYN ct mark set 0 accept` 前设独立 `SYN` 清理规则，在客户端复用临时端口时自动清除陈旧条目并消除 `conntrack` 过期引发的 `NFQUEUE` 泛洪）与两阶段 cookie 校验的安全 `SOCK_DESTROY`（先通过 `SOCK_DIAG_BY_FAMILY` 校验非 `TCP_LISTEN` 状态与精确四元组，再携带精确 64-bit `idiag_cookie` 销毁被劫持的内核孤儿套接字，绝不影响同端口共存的 Caddy / Nginx / Xray 监听进程）。在不支持动态超时集合的低版本 Linux 内核（`< 5.3`）上，`Manager.Apply()` 会自动按三级链回退：`nftables` 动态集合 → 旧版纯 `ct mark` `nftables`（Linux 3.13+）→ `iptables`/`ip6tables`。也可手动打印各平台规则：

```bash
./kot firewall-rules -c configs/server.example.yaml --os linux --backend nftables
./kot firewall-rules -c configs/server.example.yaml --os linux --backend iptables
./kot firewall-rules -c configs/client.example.yaml --os windows --backend netsh
./kot firewall-rules -c configs/client.macos-clash.example.yaml --os darwin --backend pf
```

> **Windows 客户端注意**：请确保已安装 **Npcap** 且 **Windows Defender 防火墙处于开启状态**，否则系统 `tcpip.sys` 会向远端回发 TCP `RST`。
>
> **macOS 客户端注意**：已在 Apple Silicon 真机实测验证。请使用 `--auto-firewall --firewall-backend pf`（`install-macos.sh` 与 `kot-client` 已默认启用），规则挂载于独立 `com.apple/kot` `pf` anchor，不修改 `/etc/pf.conf` 原有规则，退出时自动清理。
