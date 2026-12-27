# Clash / OpenClash Integration & Firewall `RST` Suppression

**English** | [简体中文](clash-and-firewall.zh-CN.md) | [← Back to README](../README.md)

---

## Windows & macOS (Demo) Desktop Clash Endpoints (Clash Verge Rev / Mihomo Party / FlClash)

When running `kcp-over-tcp` on Windows via `install-windows.ps1` (or `configs/client.windows-clash.example.yaml`) or on macOS via `sudo ./install-macos.sh` (**Demo**, untested on real Mac hardware; `configs/client.macos-clash.example.yaml`), three local HTTP URLs are served automatically:

| Endpoint | Use Case |
| :--- | :--- |
| `http://127.0.0.1:18080/clash.yaml` | **Standalone Clash Profile** — paste directly into Clash Verge Rev / Mihomo Party / FlClash (includes `proxy-groups` and `IP-CIDR,<VPS_IP>/32,DIRECT,no-resolve` anti-loop rules safe for TUN mode) |
| `http://127.0.0.1:18080/merge.yaml` | **Merge into Existing Subscription** — paste into Clash Verge Rev / Mihomo Party Merge/Override config to add FakeTCP nodes + anti-loop `prepend-rules` to your existing subscription |
| `http://127.0.0.1:18080/proxies.yaml` | **Pure `proxy-providers` Fragment** — for OpenClash or custom Mihomo configs |

---

## OpenClash / Mihomo LAN Gateway Integration

See [configs/client.clash-multi.example.yaml](../configs/client.clash-multi.example.yaml) for a complete multi-endpoint gateway configuration.

### Option A: `proxy-providers` Subscription URL (Recommended)

Enable `clash_provider` in `client.yaml` (or run `kcp-over-tcp clash-provider -c client.yaml`), then add a provider in OpenClash / Mihomo:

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

### Option B: Direct VLESS Node / `dialer-proxy` Chaining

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

  # Optional: accelerate any existing landing node over KCP-FakeTCP
  - name: "landing-via-kcp"
    type: vless
    server: landing.example.com
    port: 443
    uuid: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
    udp: true
    dialer-proxy: "kcp-faketcp-vless"
```

---

## Per-Node Local HTTP/HTTPS Proxy Inbound

Each endpoint in `endpoints` can expose an independent local HTTP/HTTPS (`CONNECT`) proxy port (optionally with Basic Auth via `username`/`password`), suitable for tools or plugins that require a dedicated HTTP proxy URL per node:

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

- Can coexist with `vless`, `socks5`, and `forward` on the same endpoint (each inbound uses its own port; duplicate ports are rejected at config validation).
- `install-windows.ps1` assigns per-node HTTP proxy ports automatically starting at `-HTTPBasePort 10821` (pass `-HTTPBasePort 0` to disable).
- `deploy.sh client` accepts `--http-port <port>` to enable a local HTTP proxy inbound on `127.0.0.1:<port>`.

---

## Firewall & Kernel `RST` Suppression

Because `kcp-over-tcp` injects raw TCP frames below the OS network stack, the host OS firewall **must** drop incoming Fake-TCP packets before the kernel stack sees them (otherwise the kernel emits `RST` and tears down NAT state).

Since `v1.5.4`, `kcp-over-tcp` **automatically installs scoped RST-suppression firewall rules on startup and cleans them up on `SIGINT`/`SIGTERM`** (`--auto-firewall=true --firewall-backend=auto` by default; on Linux it prefers `nftables`, falls back to `iptables`/`ip6tables`, and uses idempotent `iptables -C || -I`). Pass `--auto-firewall=false` to disable.

In `v2.0.0`, Linux `share_port` combines `nftables` kernel-plane `hijack_v4` / `hijack_v6` dynamic timeout sets (`5m` auto-refresh, with a separated `SYN` deletion rule before `SYN ct mark set 0 accept` so stale entries clear automatically on client ephemeral-port reuse and `conntrack`-expiry `NFQUEUE` floods are eliminated) with cookie-verified two-phase `SOCK_DESTROY` (`SOCK_DIAG_BY_FAMILY` lookup → verify non-`TCP_LISTEN` state & exact 4-tuple → `SOCK_DESTROY` with exact 64-bit `idiag_cookie`), cleanly reaping hijacked kernel sockets without ever disrupting co-hosted `:443` listeners (Caddy / Nginx / Xray). On older Linux kernels (`< 5.3`) lacking dynamic timeout sets, `Manager.Apply()` automatically cascades across a 3-tier fallback chain: `nftables` dynamic sets → legacy `ct mark`-only `nftables` (Linux 3.13+) → `iptables`/`ip6tables`. You can print exact rules for manual inspection or installation:

```bash
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend nftables
./kcp-over-tcp firewall-rules -c configs/server.example.yaml --os linux --backend iptables
./kcp-over-tcp firewall-rules -c configs/client.example.yaml --os windows --backend netsh
./kcp-over-tcp firewall-rules -c configs/client.macos-clash.example.yaml --os darwin --backend pf
```

> **Windows Clients**: Ensure **Npcap** is installed and **Windows Defender Firewall is enabled** (stealth mode) so WFP drops incoming packets before `tcpip.sys` can generate `RST`.
>
> **macOS Clients (Demo)**: Pass `--auto-firewall --firewall-backend pf` (enabled automatically by `install-macos.sh`). Rules are isolated under the `com.apple/kcp-over-tcp` `pf` anchor without overwriting `/etc/pf.conf`, and flushed on clean shutdown. Not yet validated on physical Mac hardware.
