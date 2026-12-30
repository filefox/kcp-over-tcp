#!/usr/bin/env bash
# KCP-over-TCP One-Click Deployment Script (Linux, root-agnostic)
# License: MPL-2.0
set -euo pipefail

ORIG_ARGS=("$@")

export PATH="/usr/local/go/bin:/usr/local/bin:/usr/sbin:/sbin:/usr/bin:/bin:$PATH"

INSTALL_BIN_FROM_ENV="${KCP_INSTALL_BIN:+true}"
CONFIG_DIR_FROM_ENV="${KCP_CONFIG_DIR:+true}"
SERVER_UNIT_FROM_ENV="${KCP_SERVER_UNIT:+true}"
CLIENT_UNIT_FROM_ENV="${KCP_CLIENT_UNIT:+true}"

INSTALL_BIN="${KOT_INSTALL_BIN:-${KCP_INSTALL_BIN:-/usr/local/bin/kot}}"
CONFIG_DIR="${KOT_CONFIG_DIR:-${KCP_CONFIG_DIR:-/etc/kot}}"
SERVER_UNIT="${KOT_SERVER_UNIT:-${KCP_SERVER_UNIT:-/etc/systemd/system/kot-server.service}}"
CLIENT_UNIT="${KOT_CLIENT_UNIT:-${KCP_CLIENT_UNIT:-/etc/systemd/system/kot-client.service}}"
USER_STATE_DIR="${KCP_STATE_DIR:-}"

# Defaults
ACTION=""
PORT="443"
PORT_SET="false"
LISTEN_PORTS=""
LISTEN_PORTS_SET="false"
SHARE_PORT="true"
SHARE_QUEUE_NUM="4430"
LISTEN_IP=""
SERVER_ADDR=""
SERVER_PORTS=""
SERVER_PORTS_SET="false"
PSK=""
PSK_SET="false"
CIPHER="auto"
CIPHER_SET="false"
TRANSPORT="auto"
TRANSPORT_SET="false"
REQUEST_FAKETCP="false"
UNPRIVILEGED="false"
DEPLOY_UNPRIVILEGED="false"
TLS_ENABLED="true"
NO_TLS_SET="false"
SNI="www.microsoft.com"
SNI_SET="false"
FINGERPRINT="chrome"
FINGERPRINT_SET="false"
KCP_MODE="brutal"
KCP_MODE_SET="false"
MTU="1350"
MTU_SET="false"
WND="4096"
WND_SET="false"
FEC="10/3"
FEC_EXPLICIT="false"
BANDWIDTH_MBPS="250"
BANDWIDTH_SET="false"
AUTO_BANDWIDTH="false"
BENCH_DETAILED="false"
SKIP_BENCH="false"
BRUTAL_MAX_LOSS="0.50"
BRUTAL_BURST_KB="48"
RECOMMENDED_STRIPE="auto"
STRIPE_CONNS="auto"
STRIPE_SET="false"
VLESS_PORT="10811"
VLESS_PORT_SET="false"
VLESS_UUID=""
SOCKS5_PORT=""
HTTP_PORT=""
CLASH_PORT="18080"
CLASH_PORT_SET="false"
PUBLIC_HOST=""
INTERFACE=""
INTERFACE_SET="false"
OUTBOUND_INTERFACE=""
OUTBOUND_INTERFACE_SET="false"
FW_BACKEND="auto"
BINARY_PATH=""
NO_CGO="true"
NON_INTERACTIVE="false"
APPEND_MODE="false"
NODE_NAME="kcp-faketcp-vless"
NODE_NAME_SET="false"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fatal() { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
KCP-over-TCP One-Click Deployment Script (Linux)

Usage:
  ./scripts/deploy.sh <server|client|bench|status|uninstall> [options]

Both server and client auto-adapt to your privilege level:
  - As root: installs system-wide systemd service with full 3-tier fallback (Fake-TCP -> UDP -> XHTTP)
  - Without root: installs under ~/.local/bin & ~/.config/kot (no firewall changes; UDP -> XHTTP)
  - Pass --require-faketcp to require Fake-TCP (auto-elevates via sudo if needed)

Commands:
  server      Install & start server (default port 443 as root, 8443 without root)
  client      Install & start client (VLESS/SOCKS5/HTTP + OpenClash provider)
  bench       Run integrated bandwidth sizing & speed test (bench-bandwidth.sh)
  status      Show running service(s), firewall rules, and OpenClash provider preview
  uninstall   Stop service(s), clean firewall rules, and remove binaries/configs

Common Options:
  --psk <secret>             Pre-shared key (server auto-generates if omitted)
  --cipher <name>            auto (default) | aes-128-gcm | aes-256-gcm | chacha20-poly1305
  --transport <mode>         auto (default) | faketcp | udp | xhttp
  --require-faketcp          Require Fake-TCP (auto-elevates via sudo if needed)
  --unprivileged             Force zero-privilege user-mode deploy (no sudo/firewall; ~/.local/bin)
  --sni <domain>             Spoofed TLS 1.3 SNI (default: www.microsoft.com)
  --fingerprint <fp>         chrome (default) | firefox | safari
  --no-tls                   Disable TLS 1.3 camouflage
  --kcp-mode <mode>          brutal (default) | fast3 | fast2 | fast | normal
  --mtu <bytes>              KCP MTU (default: 1350)
  --wnd <packets>            KCP SndWnd/RcvWnd (default: 4096)
  --fec <data/parity>        FEC override (default: auto 10/3; 0/0 disables)
  --bandwidth-mbps <mbps>    Brutal target bandwidth Mbps (alias: --bandwidth; default: 250, auto=test, 0=off)
  --auto-bandwidth           Run upload bandwidth test during server deploy
  --bench-detailed           With --auto-bandwidth, run extended verification
  --no-bench                 Skip interactive bandwidth test prompt
  --stripe-conns <auto|N>    Client multi-pipe count (alias: --stripe; default: auto, 1=off, 2..8=fixed)
  --fw-backend <backend>     auto (default) | nftables | iptables
  --interface <ifname>       Explicit L2 NIC for Fake-TCP (alias: --iface; auto if omitted)
  --binary <path>            Use a pre-built kot binary
  --no-cgo                   Build pure-Go zero-CGO static binary (default)
  --no-cgo                   Deprecated no-op (pure-Go zero-CGO static AF_PACKET is now the only build)
  --non-interactive          Fail instead of prompting for missing required options

Server Options:
  --listen-ip <ip>           Bind IP (default: "::" dual-stack)
  --port <port>              Listen port (default: 443 as root, 8443 without root)
  --listen-ports <ports>     Extra listen ports/ranges (default: 2087,2083,2096,8443 alongside :443)
  --outbound-interface <if>  Bind server outbound dials to NIC (alias: --outbound-iface; "none" disables)
  --share-port               Enable NFQUEUE port sharing (default: on when privileged)
  --no-share-port            Disable share_port
  --queue-num <num>          NFQUEUE number for share_port (default: 4430)

Client Options:
  --server <ip:port>         Remote server IPv4:Port or [IPv6]:Port (required)
  --server-ports <ports>     Extra server ports/ranges (e.g. 40443 or 40000-45000)
  --append                   Append a new endpoint to existing client.yaml (alias: --add)
  --name <node-name>         OpenClash proxy node name (default: kcp-faketcp-vless)
  --vless-port <port>        VLESS inbound port (default: 10811; "" disables)
  --uuid <uuid>              VLESS UUID (auto-generated if omitted)
  --socks5-port <port>       Optional SOCKS5 inbound port (e.g. 1080)
  --http-port <port>         Optional local HTTP proxy port (e.g. 10821)
  --clash-port <port>        OpenClash provider HTTP port (default: 18080; "" disables)
  --public-host <host>       Advertised public IP/domain (server kot:// URI & OpenClash YAML; alias: --host)

Examples:
  ./scripts/deploy.sh server --listen-ports 40443 --no-bench
  ./scripts/deploy.sh server --require-faketcp --port 443 --listen-ports 40443 --no-bench
  ./scripts/deploy.sh client --server 203.0.113.10:443 --psk "<YOUR_PSK>" --name jp
  ./scripts/deploy.sh client --append --server '[2001:db8::20]:443' --psk "<SECOND_PSK>" --name hk
  ./scripts/deploy.sh status
  ./scripts/deploy.sh uninstall
EOF
}

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        fatal "This script must be run as root (use sudo)."
    fi
}

apply_user_paths() {
    [ -n "${INSTALL_BIN_FROM_ENV:-}" ] || INSTALL_BIN="${HOME}/.local/bin/kot"
    [ -n "${CONFIG_DIR_FROM_ENV:-}" ]  || CONFIG_DIR="${HOME}/.config/kot"
    [ -n "${SERVER_UNIT_FROM_ENV:-}" ] || SERVER_UNIT="${HOME}/.config/systemd/user/kot-server.service"
    [ -n "${CLIENT_UNIT_FROM_ENV:-}" ] || CLIENT_UNIT="${HOME}/.config/systemd/user/kot-client.service"
    [ -n "$USER_STATE_DIR" ]           || USER_STATE_DIR="${HOME}/.local/state/kot"
}

has_user_systemd() {
    command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1
}

try_elevate_for_faketcp() {
    if [ "$(id -u)" -eq 0 ]; then
        return 0
    fi
    if command -v sudo >/dev/null 2>&1 && { [ -t 0 ] || sudo -n true 2>/dev/null; }; then
        info "Fake-TCP requested; elevating via sudo..."
        exec sudo "$0" "${ORIG_ARGS[@]}"
    fi
    fatal "--require-faketcp / --transport faketcp requires root/sudo (CAP_NET_RAW + host firewall). Re-run with sudo, or omit it for zero-privilege auto-deploy (UDP/XHTTP)."
}

configure_deploy_mode() {
    case "$TRANSPORT" in
        auto|faketcp|udp|xhttp) ;;
        *) fatal "Invalid --transport '$TRANSPORT' (must be auto, faketcp, udp, or xhttp)" ;;
    esac
    if [ "$REQUEST_FAKETCP" = "true" ]; then
        if [ "$UNPRIVILEGED" = "true" ]; then
            fatal "--require-faketcp / --transport faketcp cannot be combined with --unprivileged."
        fi
        try_elevate_for_faketcp
    fi
    if [ "$(id -u)" -ne 0 ] || [ "$UNPRIVILEGED" = "true" ]; then
        DEPLOY_UNPRIVILEGED="true"
        apply_user_paths
        NO_CGO="true"
    fi
}

start_user_service() {
    local svc_name="$1" unit_path="$2" pid_name="$3" desc="$4"
    shift 4
    if has_user_systemd; then
        local exec_start="" arg
        for arg in "$@"; do
            if [ -n "$exec_start" ]; then
                exec_start="${exec_start} ${arg}"
            else
                exec_start="${arg}"
            fi
        done
        mkdir -p "$(dirname "$unit_path")"
        cat > "$unit_path" <<EOF
[Unit]
Description=${desc}
After=network-online.target

[Service]
Type=simple
ExecStart=${exec_start}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF
        systemctl --user daemon-reload
        systemctl --user enable "$svc_name"
        systemctl --user restart "$svc_name"
        sleep 1
        systemctl --user is-active --quiet "$svc_name" || {
            journalctl --user -u "$svc_name" -n 20 --no-pager >&2 || true
            fatal "user service ${svc_name} failed to start."
        }
        loginctl enable-linger "$(id -un)" >/dev/null 2>&1 || true
        info "Managed via systemd user service: ${unit_path}"
    else
        mkdir -p "$USER_STATE_DIR"
        local pid_file="${USER_STATE_DIR}/${pid_name}.pid"
        local log_file="${USER_STATE_DIR}/${pid_name}.log"
        if [ -f "$pid_file" ]; then
            local old_pid
            old_pid="$(cat "$pid_file" 2>/dev/null || true)"
            if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
                kill "$old_pid" 2>/dev/null || true
                sleep 0.5
                kill -9 "$old_pid" 2>/dev/null || true
            fi
        fi
        nohup "$@" >> "$log_file" 2>&1 < /dev/null &
        local new_pid=$!
        echo "$new_pid" > "$pid_file"
        sleep 1
        if ! kill -0 "$new_pid" 2>/dev/null; then
            tail -n 20 "$log_file" >&2 || true
            fatal "kot user ${pid_name} exited immediately; see ${log_file}."
        fi
        info "Started background user ${pid_name} (systemd --user unavailable): PID=${new_pid}, log=${log_file}"
    fi
}

stop_user_service() {
    local svc_name="$1" unit_path="$2" pid_name="$3"
    if [ -f "$unit_path" ] && has_user_systemd; then
        systemctl --user disable --now "$svc_name" 2>/dev/null || true
    fi
    rm -f "$unit_path"
    if has_user_systemd; then
        systemctl --user daemon-reload 2>/dev/null || true
    fi
    local pid_file="${USER_STATE_DIR}/${pid_name}.pid"
    if [ -f "$pid_file" ]; then
        local pid
        pid="$(cat "$pid_file" 2>/dev/null || true)"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            sleep 0.5
            kill -9 "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

gen_psk() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24
    else
        od -An -tx1 -N24 /dev/urandom | tr -d ' \n'
    fi
}

gen_uuid() {
    if [ -r /proc/sys/kernel/random/uuid ]; then
        cat /proc/sys/kernel/random/uuid
    elif command -v uuidgen >/dev/null 2>&1; then
        uuidgen | tr '[:upper:]' '[:lower:]'
    else
        python3 -c 'import uuid; print(uuid.uuid4())'
    fi
}

detect_local_ipv4() {
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true
}

is_private_ipv4() {
    local ip="$1" a b
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    a="${BASH_REMATCH[1]}"
    b="${BASH_REMATCH[2]}"
    [ "$a" -eq 10 ] || [ "$a" -eq 127 ] || [ "$a" -eq 0 ] \
        || ([ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]) \
        || ([ "$a" -eq 192 ] && [ "$b" -eq 168 ]) \
        || ([ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ]) \
        || ([ "$a" -eq 169 ] && [ "$b" -eq 254 ])
}

detect_public_ipv4() {
    local url ip
    command -v curl >/dev/null 2>&1 || return 1
    for url in "https://api.ipify.org" "https://checkip.amazonaws.com" "https://ifconfig.me/ip"; do
        ip="$(curl -4fsS --max-time 3 "$url" 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && ! is_private_ipv4 "$ip"; then
            printf '%s' "$ip"
            return 0
        fi
    done
    return 1
}

detect_local_ipv6() {
    ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true
}

is_ignored_virtual_iface() {
    case "$1" in
        lo|docker*|veth*|br-*|virbr*|cni*|flannel*|kube*|calico*|podman*|cilium*|lxc*) return 0 ;;
        *) return 1 ;;
    esac
}

iface_exists() {
    command -v ip >/dev/null 2>&1 || return 1
    ip link show dev "$1" >/dev/null 2>&1
}

iface_is_up() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -o link show dev "$1" 2>/dev/null | grep -qE '<([^>]*,)?UP([,>])'
}

iface_is_ethernet() {
    command -v ip >/dev/null 2>&1 || return 1
    ip -o link show dev "$1" 2>/dev/null | grep -q 'link/ether'
}

iface_ipv4() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -4 -o addr show dev "$1" scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}' || true
}

iface_ipv6() {
    command -v ip >/dev/null 2>&1 || return 0
    ip -6 -o addr show dev "$1" scope global 2>/dev/null | awk '
        {
            split($4, a, "/"); ip = a[1]
            if (ip ~ /^f[cdCD]/) { if (ula == "") ula = ip }
            else { print ip; found = 1; exit }
        }
        END { if (!found && ula != "") print ula }
    ' || true
}

detect_default_route_iface() {
    command -v ip >/dev/null 2>&1 || return 0
    local d
    d="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)"
    if [ -z "$d" ]; then
        d="$(ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)"
    fi
    printf '%s' "$d"
}

list_candidate_egress_ifaces() {
    command -v ip >/dev/null 2>&1 || return 0
    local name ip4 ip6
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        is_ignored_virtual_iface "$name" && continue
        iface_is_up "$name" || continue
        ip4="$(iface_ipv4 "$name")"
        ip6="$(iface_ipv6 "$name")"
        if [ -n "$ip4" ] || [ -n "$ip6" ]; then
            printf '%s\n' "$name"
        fi
    done < <(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | awk -F'@' '{print $1}')
}

list_candidate_l2_ifaces() {
    local name
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        iface_is_ethernet "$name" && printf '%s\n' "$name"
    done < <(list_candidate_egress_ifaces)
}

# Returns: 0 = reachable, 1 = unreachable, 2 = unknown (curl unavailable)
probe_iface_egress() {
    local name="$1"
    command -v curl >/dev/null 2>&1 || return 2
    local ip4 ip6 urls url fam code
    ip4="$(iface_ipv4 "$name")"
    ip6="$(iface_ipv6 "$name")"
    if [ -n "${KCP_EGRESS_PROBE_URLS:-}" ]; then
        urls="$KCP_EGRESS_PROBE_URLS"
    elif [ -n "$ip4" ]; then
        urls="http://1.1.1.1 http://223.5.5.5"
    elif [ -n "$ip6" ]; then
        urls="http://[2606:4700:4700::1111]"
    else
        return 1
    fi
    for url in $urls; do
        fam=""
        if [[ "$url" == *"://["* ]]; then
            fam="-6"
        elif [ -n "$ip4" ]; then
            fam="-4"
        fi
        code="$(curl --noproxy '*' $fam --interface "$name" --connect-timeout 2 --max-time 3 -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
        if [[ "$code" =~ ^[0-9]{3}$ ]] && [ "$code" != "000" ]; then
            return 0
        fi
    done
    return 1
}

resolve_iface_choice() {
    local choice="$1"
    shift
    local items=("$@")
    if [[ "$choice" =~ ^[0-9]+$ ]]; then
        local idx=$((choice - 1))
        if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#items[@]}" ]; then
            printf '%s' "${items[$idx]}"
            return 0
        fi
        return 1
    fi
    printf '%s' "$choice"
    return 0
}

validate_explicit_interfaces() {
    local mode="$1"
    if [ "$OUTBOUND_INTERFACE_SET" = "true" ]; then
        local lc_out
        lc_out="$(printf '%s' "$OUTBOUND_INTERFACE" | tr '[:upper:]' '[:lower:]')"
        if [ -z "$lc_out" ] || [ "$lc_out" = "none" ]; then
            OUTBOUND_INTERFACE=""
        fi
    fi
    if [ "$mode" = "client" ] && [ "$OUTBOUND_INTERFACE_SET" = "true" ] && [ -n "$OUTBOUND_INTERFACE" ]; then
        fatal "--outbound-interface is only supported in server mode (use --interface in client mode)"
    fi
    if [ -n "$INTERFACE" ]; then
        iface_exists "$INTERFACE" || fatal "Interface '${INTERFACE}' not found."
        iface_is_up "$INTERFACE" || fatal "Interface '${INTERFACE}' is down."
        iface_is_ethernet "$INTERFACE" || fatal "Interface '${INTERFACE}' is not an L2 Ethernet interface. Fake-TCP requires Ethernet; use --outbound-interface for L3 tunnels like wg0/tun0."
    fi
    if [ -n "$OUTBOUND_INTERFACE" ]; then
        iface_exists "$OUTBOUND_INTERFACE" || fatal "Outbound interface '${OUTBOUND_INTERFACE}' not found."
        iface_is_up "$OUTBOUND_INTERFACE" || fatal "Outbound interface '${OUTBOUND_INTERFACE}' is down."
    fi
}

print_iface_candidates() {
    local default_iface="$1" show_probe="$2"
    shift 2
    local names=("$@")
    local i=0 n kind ip4 ip6 tags pstat
    echo ""
    echo "Detected network interfaces:"
    for n in "${names[@]}"; do
        i=$((i + 1))
        if iface_is_ethernet "$n"; then kind="L2"; else kind="L3"; fi
        ip4="$(iface_ipv4 "$n")"
        ip6="$(iface_ipv6 "$n")"
        tags=""
        [ "$n" = "$default_iface" ] && tags="${tags} [default-route]"
        if [ "$show_probe" = "true" ]; then
            pstat="${PROBE_STATUS[$n]:-unknown}"
            tags="${tags} [egress: ${pstat}]"
        fi
        printf "  %d) %-14s (%s)  v4=%-15s  v6=%s%s\n" "$i" "$n" "$kind" "${ip4:--}" "${ip6:--}" "$tags"
    done
    echo ""
}

resolve_server_interfaces() {
    command -v ip >/dev/null 2>&1 || return 0
    local -a l2_ifaces=() egress_ifaces=() ok_egress_ifaces=()
    mapfile -t l2_ifaces < <(list_candidate_l2_ifaces)
    mapfile -t egress_ifaces < <(list_candidate_egress_ifaces)
    local default_iface
    default_iface="$(detect_default_route_iface)"

    # If the default route sits on an L3 tunnel (e.g. wg0) and only one L2 NIC exists,
    # auto-bind Fake-TCP capture/injection to that L2 NIC so rawlink won't fail.
    if [ "$INTERFACE_SET" != "true" ] && [ -n "$default_iface" ] && ! iface_is_ethernet "$default_iface" && [ "${#l2_ifaces[@]}" -eq 1 ]; then
        INTERFACE="${l2_ifaces[0]}"
        info "Default route '${default_iface}' is L3; auto-selected L2 Fake-TCP interface '${INTERFACE}'."
    fi

    if [ "${#egress_ifaces[@]}" -lt 2 ]; then
        return 0
    fi

    declare -A PROBE_STATUS=()
    local did_probe="false"
    local default_egress_ok="unknown"
    if [ "$OUTBOUND_INTERFACE_SET" != "true" ]; then
        did_probe="true"
        info "Multiple network interfaces detected (${#egress_ifaces[@]}); probing outbound reachability..."
        local n rc
        for n in "${egress_ifaces[@]}"; do
            if probe_iface_egress "$n"; then
                rc=0
            else
                rc=$?
            fi
            case "$rc" in
                0)
                    PROBE_STATUS["$n"]="OK"
                    ok_egress_ifaces+=("$n")
                    [ "$n" = "$default_iface" ] && default_egress_ok="true"
                    ;;
                1)
                    PROBE_STATUS["$n"]="FAIL"
                    [ "$n" = "$default_iface" ] && default_egress_ok="false"
                    ;;
                *)
                    PROBE_STATUS["$n"]="unknown"
                    ;;
            esac
        done
    fi

    local show_table="false"
    if [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ]; then
        if { [ "$INTERFACE_SET" != "true" ] && [ "${#l2_ifaces[@]}" -ge 2 ]; } || [ "$OUTBOUND_INTERFACE_SET" != "true" ]; then
            show_table="true"
        fi
    elif [ "$did_probe" = "true" ]; then
        show_table="true"
    fi
    if [ "$show_table" = "true" ]; then
        print_iface_candidates "$default_iface" "$did_probe" "${egress_ifaces[@]}"
    fi

    if [ "$INTERFACE_SET" != "true" ] && [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ] && [ "${#l2_ifaces[@]}" -ge 2 ]; then
        local in_choice resolved
        read -rp "Select Fake-TCP inbound L2 interface [Enter for auto, or number/name]: " in_choice
        if [ -n "$in_choice" ]; then
            resolved="$(resolve_iface_choice "$in_choice" "${egress_ifaces[@]}")" || fatal "Invalid interface selection: '${in_choice}'"
            iface_exists "$resolved" || fatal "Interface '${resolved}' not found."
            iface_is_up "$resolved" || fatal "Interface '${resolved}' is down."
            iface_is_ethernet "$resolved" || fatal "Interface '${resolved}' is not an L2 Ethernet interface. Fake-TCP requires Ethernet; use --outbound-interface for L3 tunnels like wg0/tun0."
            INTERFACE="$resolved"
            INTERFACE_SET="true"
        fi
    fi

    if [ "$OUTBOUND_INTERFACE_SET" != "true" ]; then
        local rec_out=""
        if [ "$default_egress_ok" != "true" ] && [ "${#ok_egress_ifaces[@]}" -eq 1 ]; then
            rec_out="${ok_egress_ifaces[0]}"
        fi

        if [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ]; then
            local out_choice lc_choice resolved
            if [ -n "$rec_out" ]; then
                read -rp "Only '${rec_out}' has outbound internet access (default route '${default_iface:-none}' unreachable). Set outbound_interface='${rec_out}'? [Y/n or iface/none]: " out_choice
                lc_choice="$(printf '%s' "${out_choice:-y}" | tr '[:upper:]' '[:lower:]')"
                case "$lc_choice" in
                    y|yes)
                        OUTBOUND_INTERFACE="$rec_out"
                        OUTBOUND_INTERFACE_SET="true"
                        ;;
                    n|no|none)
                        OUTBOUND_INTERFACE=""
                        OUTBOUND_INTERFACE_SET="true"
                        ;;
                    *)
                        resolved="$(resolve_iface_choice "$out_choice" "${egress_ifaces[@]}")" || fatal "Invalid outbound interface selection: '${out_choice}'"
                        iface_exists "$resolved" || fatal "Outbound interface '${resolved}' not found."
                        iface_is_up "$resolved" || fatal "Outbound interface '${resolved}' is down."
                        OUTBOUND_INTERFACE="$resolved"
                        OUTBOUND_INTERFACE_SET="true"
                        ;;
                esac
            else
                read -rp "Select server outbound_interface [Enter for auto (OS routing), or number/name]: " out_choice
                if [ -n "$out_choice" ]; then
                    lc_choice="$(printf '%s' "$out_choice" | tr '[:upper:]' '[:lower:]')"
                    if [ "$lc_choice" = "none" ]; then
                        OUTBOUND_INTERFACE=""
                        OUTBOUND_INTERFACE_SET="true"
                    else
                        resolved="$(resolve_iface_choice "$out_choice" "${egress_ifaces[@]}")" || fatal "Invalid outbound interface selection: '${out_choice}'"
                        iface_exists "$resolved" || fatal "Outbound interface '${resolved}' not found."
                        iface_is_up "$resolved" || fatal "Outbound interface '${resolved}' is down."
                        OUTBOUND_INTERFACE="$resolved"
                        OUTBOUND_INTERFACE_SET="true"
                    fi
                fi
            fi
        elif [ -n "$rec_out" ]; then
            OUTBOUND_INTERFACE="$rec_out"
            OUTBOUND_INTERFACE_SET="true"
            warn "Default route '${default_iface:-none}' failed outbound probe; auto-selected sole working egress interface '${rec_out}' (--outbound-interface none disables)."
        fi
    fi
}

resolve_client_interface() {
    command -v ip >/dev/null 2>&1 || return 0
    if [ "$APPEND_MODE" = "true" ] || [ "$INTERFACE_SET" = "true" ] || [ "$NON_INTERACTIVE" = "true" ] || [ ! -t 0 ]; then
        return 0
    fi
    local -a l2_ifaces=()
    mapfile -t l2_ifaces < <(list_candidate_l2_ifaces)
    if [ "${#l2_ifaces[@]}" -lt 2 ]; then
        return 0
    fi
    local default_iface in_choice resolved
    default_iface="$(detect_default_route_iface)"
    print_iface_candidates "$default_iface" "false" "${l2_ifaces[@]}"
    read -rp "Select Fake-TCP client interface [Enter for auto route to server, or number/name]: " in_choice
    if [ -n "$in_choice" ]; then
        resolved="$(resolve_iface_choice "$in_choice" "${l2_ifaces[@]}")" || fatal "Invalid interface selection: '${in_choice}'"
        iface_exists "$resolved" || fatal "Interface '${resolved}' not found."
        iface_is_up "$resolved" || fatal "Interface '${resolved}' is down."
        iface_is_ethernet "$resolved" || fatal "Interface '${resolved}' is not an L2 Ethernet interface."
        INTERFACE="$resolved"
        INTERFACE_SET="true"
    fi
}

detect_fw_backend_optional() {
    if [ "$FW_BACKEND" != "auto" ]; then
        echo "$FW_BACKEND"
        return 0
    fi
    if command -v nft >/dev/null 2>&1; then
        echo "nftables"
    elif command -v iptables >/dev/null 2>&1 || command -v ip6tables >/dev/null 2>&1; then
        echo "iptables"
    else
        echo ""
    fi
    return 0
}

detect_fw_backend() {
    local fw
    fw="$(detect_fw_backend_optional)"
    if [ -n "$fw" ]; then
        echo "$fw"
        return 0
    fi
    fatal "Neither nftables nor iptables/ip6tables found. Install nftables or iptables first."
}

install_pkg_deps() {
    local need_dev="$1"
    if [ "$(id -u)" -ne 0 ] || [ "$DEPLOY_UNPRIVILEGED" = "true" ]; then
        return 0
    fi
    local has_fw="false"
    if command -v nft >/dev/null 2>&1 || command -v iptables >/dev/null 2>&1 || command -v ip6tables >/dev/null 2>&1; then
        has_fw="true"
    fi
    if [ "$has_fw" = "true" ]; then
        return 0
    fi

    if command -v apt-get >/dev/null 2>&1; then
        info "Installing runtime dependencies via apt-get..."
        DEBIAN_FRONTEND=noninteractive apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q nftables
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q iptables
    else
        warn "Unknown package manager; ensure nftables or iptables is installed."
    fi
}

install_binary() {
    local script_dir repo_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    repo_dir="$(cd "$script_dir/.." && pwd)"
    mkdir -p "$(dirname "$INSTALL_BIN")"

    if [ -n "$BINARY_PATH" ]; then
        [ -f "$BINARY_PATH" ] || fatal "Binary not found: $BINARY_PATH"
        install_pkg_deps "false"
        install -m 0755 "$BINARY_PATH" "$INSTALL_BIN"
        ok "Installed pre-built binary to $INSTALL_BIN"
        return
    fi

    # Auto-detect pre-built static pure-Go binary inside an extracted GitHub Release archive.
    if [ ! -f "$repo_dir/go.mod" ] && [ -f "$repo_dir/kot" ]; then
        install_pkg_deps "false"
        install -m 0755 "$repo_dir/kot" "$INSTALL_BIN"
        ok "Installed bundled pure-Go static binary ($repo_dir/kot) to $INSTALL_BIN"
        return
    fi
    if [ -f "$repo_dir/kot-static" ]; then
        install_pkg_deps "false"
        install -m 0755 "$repo_dir/kot-static" "$INSTALL_BIN"
        ok "Installed bundled pure-Go static binary ($repo_dir/kot-static) to $INSTALL_BIN"
        return
    fi

    if [ -f "$repo_dir/go.mod" ] && command -v go >/dev/null 2>&1; then
        install_pkg_deps "false"
        info "Building kot from source ($repo_dir)..."
        local ldflags="-s -w"
        local build_ver build_commit build_date
        build_ver="$(git -C "$repo_dir" describe --tags --exact-match 2>/dev/null || true)"
        [ -n "$build_ver" ] && ldflags+=" -X main.version=${build_ver}"
        build_commit="$(git -C "$repo_dir" rev-parse --short HEAD 2>/dev/null || true)"
        [ -n "$build_commit" ] && ldflags+=" -X main.commit=${build_commit}"
        build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        ldflags+=" -X main.buildDate=${build_date}"
        (cd "$repo_dir" && CGO_ENABLED=0 go build -trimpath -ldflags="${ldflags}" -o "$INSTALL_BIN" ./cmd/kot)
        ok "Built pure-Go static binary at $INSTALL_BIN"
        chmod 0755 "$INSTALL_BIN"
        return
    fi

    if [ -x "$INSTALL_BIN" ]; then
        install_pkg_deps "false"
        ok "Using existing binary at $INSTALL_BIN"
        return
    fi

    fatal "No binary found and Go source/toolchain unavailable. Pass --binary <path-to-kot> or run inside the repository with Go installed."
}

parse_fec() {
    DATA_SHARDS="${FEC%%/*}"
    PARITY_SHARDS="${FEC##*/}"
    if ! [[ "$DATA_SHARDS" =~ ^[0-9]+$ ]] || ! [[ "$PARITY_SHARDS" =~ ^[0-9]+$ ]]; then
        fatal "Invalid --fec format '$FEC' (expected e.g. 10/3 or 0/0)"
    fi
}

find_bench_script() {
    local script_dir
    script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if [ -f "$script_dir/bench-bandwidth.sh" ]; then
        echo "$script_dir/bench-bandwidth.sh"
        return 0
    fi
    return 1
}

maybe_bench_server_bandwidth() {
    local bench_script
    if ! bench_script="$(find_bench_script)"; then
        if [ "$AUTO_BANDWIDTH" = "true" ]; then
            warn "bench-bandwidth.sh not found next to deploy.sh; falling back to default bandwidth_mbps=${BANDWIDTH_MBPS}."
        fi
        return 0
    fi

    local run_test="false"
    if [ "$AUTO_BANDWIDTH" = "true" ]; then
        run_test="true"
    elif [ "$BANDWIDTH_SET" != "true" ] && [ "$SKIP_BENCH" != "true" ] && [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ]; then
        echo ""
        read -rp "Run lightweight upload bandwidth test (~3-43 MiB) to auto-configure bandwidth_mbps? [y/N] (Enter to skip, default ${BANDWIDTH_MBPS} Mbps): " ans
        case "${ans:-N}" in
            [yY]|[yY][eE][sS]) run_test="true" ;;
            *) info "Skipped bandwidth test (using default bandwidth_mbps=${BANDWIDTH_MBPS})." ;;
        esac
    fi

    if [ "$run_test" != "true" ]; then
        return 0
    fi

    local tmp_env="/tmp/.kcp_deploy_bench_$$.env"
    rm -f "$tmp_env"
    local args=("server" "--fec" "${FEC}" "--out-env" "$tmp_env")
    if [ -n "$OUTBOUND_INTERFACE" ]; then
        args+=("--interface" "${OUTBOUND_INTERFACE}")
    fi
    if [ "$BENCH_DETAILED" = "true" ]; then
        args+=("--detailed")
    fi

    info "Running integrated bandwidth sizing test..."
    if bash "$bench_script" "${args[@]}" && [ -f "$tmp_env" ]; then
        # shellcheck disable=SC1090
        source "$tmp_env"
        if [ "${BENCH_LARGE_GAP:-0}" = "1" ] && [ "$BENCH_DETAILED" != "true" ] && [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ]; then
            echo ""
            read -rp "Large burst/steady variance detected. Run detailed verification (~90 MiB / speedtest)? [y/N]: " dans
            case "${dans:-N}" in
                [yY]|[yY][eE][sS])
                    rm -f "$tmp_env"
                    if bash "$bench_script" server --fec "${FEC}" --detailed --out-env "$tmp_env" && [ -f "$tmp_env" ]; then
                        # shellcheck disable=SC1090
                        source "$tmp_env"
                    fi
                    ;;
            esac
        fi
        if [[ "${BENCH_REC_BW:-}" =~ ^[0-9]+$ ]]; then
            BANDWIDTH_MBPS="${BENCH_REC_BW}"
            RECOMMENDED_STRIPE="${BENCH_REC_STRIPE:-auto}"
            BRUTAL_MAX_LOSS="${BENCH_REC_MAX_LOSS:-0.50}"
            BRUTAL_BURST_KB="${BENCH_REC_BURST_KB:-48}"
            if [ "$WND_SET" != "true" ] && [[ "${BENCH_REC_WND:-}" =~ ^[0-9]+$ ]]; then
                WND="${BENCH_REC_WND}"
            fi
            ok "Applied auto-detected parameters: bandwidth_mbps=${BANDWIDTH_MBPS}, wnd=${WND}, max_loss=${BRUTAL_MAX_LOSS}, burst=${BRUTAL_BURST_KB}KB (client stripe_conns=${RECOMMENDED_STRIPE})"
        fi
    else
        warn "Bandwidth test did not complete; keeping bandwidth_mbps=${BANDWIDTH_MBPS}."
    fi
    rm -f "$tmp_env"
}

deploy_server() {
    configure_deploy_mode
    parse_fec

    local need_fw="true"
    if [ "$DEPLOY_UNPRIVILEGED" = "true" ] || [ "$TRANSPORT" = "udp" ] || [ "$TRANSPORT" = "xhttp" ]; then
        need_fw="false"
    fi

    if [ "$DEPLOY_UNPRIVILEGED" = "true" ]; then
        if [ "$PORT_SET" != "true" ] && [ "$PORT" = "443" ]; then
            PORT="8443"
            info "Non-root/unprivileged mode: defaulting server port to ${PORT} (override with --port)."
        fi
        SHARE_PORT="false"
        info "Server mode: zero-privilege user deployment (transports=[${TRANSPORT}], no root/firewall changes; bin=${INSTALL_BIN}, cfg=${CONFIG_DIR})"
    elif [ "$need_fw" = "false" ]; then
        SHARE_PORT="false"
        info "Server mode: privileged system service with zero-privilege transport=${TRANSPORT} (skipping firewall rules)"
    else
        info "Server mode: privileged system service (transports=[${TRANSPORT}]: Fake-TCP preferred with auto fallback)"
    fi

    if [ "$need_fw" = "true" ]; then
        validate_explicit_interfaces server
        resolve_server_interfaces
    fi
    maybe_bench_server_bandwidth
    install_binary
    local fw=""
    if [ "$need_fw" = "true" ]; then
        fw="$(detect_fw_backend_optional)"
        if [ -z "$fw" ]; then
            if [ "$REQUEST_FAKETCP" = "true" ]; then
                fatal "Neither nftables nor iptables/ip6tables found. Install nftables or iptables first."
            fi
            warn "Neither nftables nor iptables/ip6tables found; skipping Fake-TCP firewall setup (server will auto-serve UDP/XHTTP)."
            need_fw="false"
            SHARE_PORT="false"
        fi
    fi

    if [ "$LISTEN_PORTS_SET" != "true" ] && [ "$PORT" = "443" ]; then
        LISTEN_PORTS="2087,2083,2096,8443"
    fi

    local listen_addr advertise_ip advertise_ip6
    advertise_ip=""
    advertise_ip6=""
    if [ -z "$LISTEN_IP" ]; then
        listen_addr="[::]:${PORT}"
        if [ -n "$INTERFACE" ]; then
            advertise_ip="$(iface_ipv4 "$INTERFACE")"
            advertise_ip6="$(iface_ipv6 "$INTERFACE")"
        fi
        if [ -z "$advertise_ip" ] && [ -z "$advertise_ip6" ]; then
            advertise_ip="$(detect_local_ipv4 2>/dev/null || true)"
            advertise_ip6="$(detect_local_ipv6 2>/dev/null || true)"
        fi
        if [ -z "$advertise_ip" ] && [ -n "$advertise_ip6" ]; then
            advertise_ip="[${advertise_ip6}]"
            advertise_ip6=""
        fi
        [ -n "$advertise_ip" ] || advertise_ip="[::]"
    elif [[ "$LISTEN_IP" == *:* ]]; then
        local clean_ip="${LISTEN_IP#[}"
        clean_ip="${clean_ip%]}"
        listen_addr="[${clean_ip}]:${PORT}"
        advertise_ip="[${clean_ip}]"
    else
        listen_addr="${LISTEN_IP}:${PORT}"
        advertise_ip="${LISTEN_IP}"
    fi
    if [ -n "$PUBLIC_HOST" ]; then
        if [[ "$PUBLIC_HOST" == *:* && "$PUBLIC_HOST" != \[*\] ]]; then
            advertise_ip="[${PUBLIC_HOST}]"
        else
            advertise_ip="$PUBLIC_HOST"
        fi
    elif [ "$advertise_ip" = "[::]" ] || is_private_ipv4 "$advertise_ip"; then
        local pub4
        pub4="$(detect_public_ipv4 || true)"
        if [ -n "$pub4" ]; then
            advertise_ip="$pub4"
        elif is_private_ipv4 "$advertise_ip"; then
            warn "Detected private IPv4 (${advertise_ip}); pass --public-host <PUBLIC_IP> if clients connect over WAN."
        fi
    fi
    if [ -z "$PSK" ]; then
        PSK="$(gen_psk)"
        info "Auto-generated PSK."
    fi
    [[ "$BANDWIDTH_MBPS" =~ ^[0-9]+$ ]] || fatal "Invalid --bandwidth-mbps '$BANDWIDTH_MBPS' (must be integer >= 0)"

    mkdir -p "$CONFIG_DIR"
    local tmp_cfg="$CONFIG_DIR/server.yaml.tmp.$$"
    trap 'rm -f "$tmp_cfg"' RETURN

    {
        cat <<EOF
mode: server
psk: "${PSK}"
cipher: ${CIPHER}
transports: ["${TRANSPORT}"]
listen_addr: "${listen_addr}"
EOF
        local lp_yaml
        lp_yaml="$(format_port_list_yaml "$LISTEN_PORTS")"
        if [ -n "$lp_yaml" ]; then
            echo "listen_ports: ${lp_yaml}"
        fi
        cat <<EOF
share_port: ${SHARE_PORT}
share_queue_num: ${SHARE_QUEUE_NUM}
EOF
        if [ -n "$INTERFACE" ]; then
            echo "interface: \"$(yaml_escape "$INTERFACE")\""
        fi
        if [ -n "$OUTBOUND_INTERFACE" ]; then
            echo "outbound_interface: \"$(yaml_escape "$OUTBOUND_INTERFACE")\""
        fi
        cat <<EOF
verify_checksum: true
pending_limit: 4096
pending_timeout: 5s
session_timeout: 120s
tls:
  enabled: ${TLS_ENABLED}
  server_names:
    - "${SNI}"
kcp:
  mode: ${KCP_MODE}
  mtu: ${MTU}
  sndwnd: ${WND}
  rcvwnd: ${WND}
  data_shards: ${DATA_SHARDS}
  parity_shards: ${PARITY_SHARDS}
  auto_fec: true
  bandwidth_mbps: ${BANDWIDTH_MBPS}
  brutal_max_loss: ${BRUTAL_MAX_LOSS}
  brutal_burst_kb: ${BRUTAL_BURST_KB}
EOF
    } > "$tmp_cfg"

    local val_err
    if ! val_err="$("$INSTALL_BIN" firewall-rules -c "$tmp_cfg" --mode server --os linux --backend "${fw:-nftables}" 2>&1 >/dev/null)"; then
        fatal "Generated server config failed validation (existing config untouched): ${val_err}"
    fi

    if [ -f "$CONFIG_DIR/server.yaml" ]; then
        cp "$CONFIG_DIR/server.yaml" "$CONFIG_DIR/server.yaml.bak.$(date +%s)"
    fi
    mv "$tmp_cfg" "$CONFIG_DIR/server.yaml"
    chmod 0600 "$CONFIG_DIR/server.yaml"

    local fw_args=""
    local fw_label="skipped (zero-privilege / auto-fallback)"
    if [ "$need_fw" = "true" ]; then
        fw_label="auto (built-in, prefer ${fw})"
        if [ "$FW_BACKEND" != "auto" ]; then
            fw_args=" --firewall-backend ${FW_BACKEND}"
            fw_label="${FW_BACKEND} (built-in)"
        fi
    else
        fw_args=" --auto-firewall=false"
    fi

    if [ "$DEPLOY_UNPRIVILEGED" = "true" ]; then
        start_user_service "kot-server" "$SERVER_UNIT" "server" "KCP-over-TCP Zero-Privilege User Server" \
            "$INSTALL_BIN" server -c "${CONFIG_DIR}/server.yaml" --auto-firewall=false --stats-interval 60s
    else
        cat > "$SERVER_UNIT" <<EOF
[Unit]
Description=KCP-over-TCP Proxy Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} server -c ${CONFIG_DIR}/server.yaml${fw_args} --stats-interval 60s
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

        systemctl daemon-reload
        systemctl enable kot-server
        systemctl restart kot-server
        sleep 1
        systemctl is-active --quiet kot-server || {
            journalctl -u kot-server -n 20 --no-pager >&2
            fatal "kot-server failed to start."
        }
    fi

    echo ""
    ok "KCP-over-TCP Server deployed and running!"
    echo "------------------------------------------------------------------"
    echo "  Listen Addr : ${listen_addr}"
    echo "  Transports  : ${TRANSPORT}"
    [ -n "$LISTEN_PORTS" ] && echo "  Extra Ports : ${LISTEN_PORTS}"
    echo "  Inbound NIC : ${INTERFACE:-auto}"
    echo "  Outbound NIC: ${OUTBOUND_INTERFACE:-auto (OS routing)}"
    echo "  PSK         : ${PSK}"
    echo "  Cipher      : ${CIPHER}"
    echo "  TLS 1.3 SNI : ${SNI} (enabled=${TLS_ENABLED})"
    local fec_label="auto (0%..60%, base ${DATA_SHARDS}/${PARITY_SHARDS})"
    local cli_fec_arg=""
    if [ "$DATA_SHARDS" = "0" ] && [ "$PARITY_SHARDS" = "0" ]; then
        fec_label="disabled (0/0)"
        cli_fec_arg=" --fec 0/0"
    elif [ "${FEC_EXPLICIT:-false}" = "true" ] && [ "${FEC}" != "10/3" ]; then
        cli_fec_arg=" --fec ${DATA_SHARDS}/${PARITY_SHARDS}"
    fi
    local cli_ports_arg=""
    if [ -n "$LISTEN_PORTS" ]; then
        cli_ports_arg=" --server-ports ${LISTEN_PORTS}"
    fi
    echo "  KCP / FEC   : mode=${KCP_MODE}, mtu=${MTU}, wnd=${WND}, fec=${fec_label}, bw=${BANDWIDTH_MBPS}Mbps"
    echo "  Firewall    : ${fw_label}"
    echo "  Config      : ${CONFIG_DIR}/server.yaml"
    echo "------------------------------------------------------------------"
    local share_host="${advertise_ip#[}"
    share_host="${share_host%]}"
    local share_name="$NODE_NAME"
    if [ "${NODE_NAME_SET:-false}" != "true" ]; then
        share_name="$(hostname -s 2>/dev/null || echo kot-node)"
    fi
    local kot_uri="" kot_uri6="" share_err=""
    if [ -n "$share_host" ] && [ "$share_host" != "::" ]; then
        if ! kot_uri="$("$INSTALL_BIN" share -c "${CONFIG_DIR}/server.yaml" --host "$share_host" --name "$share_name" --no-qr 2>&1)"; then
            share_err="$kot_uri"
            kot_uri=""
        fi
    else
        if ! kot_uri="$("$INSTALL_BIN" share -c "${CONFIG_DIR}/server.yaml" --name "$share_name" --no-qr 2>&1)"; then
            share_err="$kot_uri"
            kot_uri=""
        fi
    fi
    if [ -n "$advertise_ip6" ]; then
        kot_uri6="$("$INSTALL_BIN" share -c "${CONFIG_DIR}/server.yaml" --host "$advertise_ip6" --name "${share_name}-v6" --no-qr 2>/dev/null || true)"
    fi
    if [ -n "$kot_uri" ]; then
        echo "kot:// 导入链接 (Import URI):"
        echo "  ${kot_uri}"
        [ -n "$kot_uri6" ] && echo "  ${kot_uri6}"
        echo "快速启动 (One-line client):"
        echo "  kot run '${kot_uri}'"
        echo "随时重新导出 (Re-export):"
        echo "  ${INSTALL_BIN} url -c ${CONFIG_DIR}/server.yaml"
        echo "------------------------------------------------------------------"
    elif [ -n "$share_err" ]; then
        warn "Failed to generate kot:// import URI: ${share_err}"
        echo "------------------------------------------------------------------"
    fi
    echo "Client deploy command:"
    echo "  ./scripts/deploy.sh client --server ${advertise_ip}:${PORT}${cli_ports_arg} --psk '${PSK}' --sni ${SNI}${cli_fec_arg} --bandwidth ${BANDWIDTH_MBPS}"
    if [ -n "$advertise_ip6" ]; then
        echo "  # Or via IPv6:"
        echo "  ./scripts/deploy.sh client --server '[${advertise_ip6}]:${PORT}'${cli_ports_arg} --psk '${PSK}' --sni ${SNI}${cli_fec_arg} --bandwidth ${BANDWIDTH_MBPS}"
    fi
}

yaml_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "$s"
}

format_port_list_yaml() {
    local raw="$1" item trimmed out=""
    [ -n "$raw" ] || return 0
    local IFS=','
    for item in $raw; do
        trimmed="$(printf '%s' "$item" | tr -d '[:space:]')"
        [ -n "$trimmed" ] || continue
        if [ -n "$out" ]; then
            out="${out}, \"$(yaml_escape "$trimmed")\""
        else
            out="\"$(yaml_escape "$trimmed")\""
        fi
    done
    [ -n "$out" ] && printf '[%s]' "$out"
}

validate_port_num() {
    local label="$1" p="$2"
    if ! [[ "$p" =~ ^[0-9]+$ ]] || [ "$p" -lt 1 ] || [ "$p" -gt 65535 ]; then
        fatal "Invalid ${label} port '${p}' (must be 1..65535)"
    fi
}

extract_used_ports() {
    local cfg="$1"
    awk '
        {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ /^[[:space:]]*listen:[[:space:]]*/) {
                sub(/^[[:space:]]*listen:[[:space:]]*/, "", line)
                gsub(/["'"'"'[:space:]]/, "", line)
                n = split(line, parts, ":")
                if (n >= 2 && parts[n] ~ /^[0-9]+$/) {
                    print parts[n]
                }
            }
        }
    ' "$cfg" | sort -u
}

port_is_used() {
    local port="$1" used_ports="$2"
    [ -n "$used_ports" ] && printf '%s\n' "$used_ports" | grep -qxF "$port"
}

next_free_port() {
    local p="$1" used_ports="$2"
    while port_is_used "$p" "$used_ports"; do
        p=$((p + 1))
        if [ "$p" -gt 65535 ]; then
            fatal "No free TCP port available above ${1}"
        fi
    done
    printf '%s\n' "$p"
}

extract_endpoint_names() {
    local cfg="$1"
    awk '
        BEGIN { in_ep = 0 }
        {
            line = $0
            sub(/#.*/, "", line)
            if (in_ep && line ~ /^[^[:space:]]/) {
                in_ep = 0
            }
            if (!in_ep && line ~ /^endpoints:[[:space:]]*$/) {
                in_ep = 1
                next
            }
            if (in_ep && line ~ /^[[:space:]]*(-[[:space:]]*)?name:[[:space:]]*/) {
                sub(/^[[:space:]]*(-[[:space:]]*)?name:[[:space:]]*/, "", line)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                if ((line ~ /^".*"$/) || (line ~ /^'"'"'.*'"'"'$/)) {
                    line = substr(line, 2, length(line) - 2)
                }
                if (length(line) > 0) {
                    print line
                }
            }
        }
    ' "$cfg"
}

name_is_used() {
    local name="$1" used_names="$2"
    [ -n "$used_names" ] && printf '%s\n' "$used_names" | grep -qxF "$name"
}

has_top_level_psk() {
    local cfg="$1"
    awk '
        {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ /^psk:[[:space:]]*/) {
                sub(/^psk:[[:space:]]*/, "", line)
                gsub(/["'"'"'[:space:]]/, "", line)
                if (length(line) > 0) { found = 1; exit 0 }
            }
        }
        END { exit(found ? 0 : 1) }
    ' "$cfg"
}

has_endpoints_section() {
    local cfg="$1"
    awk '
        {
            line = $0
            sub(/#.*/, "", line)
            if (line ~ /^endpoints:[[:space:]]*(\[\])?[[:space:]]*$/) {
                found = 1
                exit 0
            }
        }
        END { exit(found ? 0 : 1) }
    ' "$cfg"
}

extract_clash_provider_field() {
    local cfg="$1" field="$2"
    awk -v field="$field" '
        BEGIN { in_cp = 0 }
        {
            line = $0
            sub(/#.*/, "", line)
            if (in_cp && line ~ /^[^[:space:]]/) { in_cp = 0 }
            if (!in_cp && line ~ /^clash_provider:[[:space:]]*$/) { in_cp = 1; next }
            if (in_cp && line ~ ("^[[:space:]]+" field ":[[:space:]]*")) {
                sub("^[[:space:]]+" field ":[[:space:]]*", "", line)
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                if ((line ~ /^".*"$/) || (line ~ /^'"'"'.*'"'"'$/)) {
                    line = substr(line, 2, length(line) - 2)
                }
                print line
                exit 0
            }
        }
    ' "$cfg"
}

append_endpoint_to_yaml() {
    local src_cfg="$1" snippet_file="$2" dst_cfg="$3"
    awk -v snippet_file="$snippet_file" '
        BEGIN {
            in_ep = 0
            inserted = 0
            snippet = ""
            while ((getline line < snippet_file) > 0) {
                snippet = snippet line "\n"
            }
            close(snippet_file)
        }
        {
            if (in_ep && $0 ~ /^[^[:space:]#]/) {
                printf "\n%s\n", snippet
                inserted = 1
                in_ep = 0
            }
            if (!in_ep && !inserted && $0 ~ /^endpoints:[[:space:]]*(\[\])?[[:space:]]*(#.*)?$/) {
                in_ep = 1
                if ($0 ~ /^endpoints:[[:space:]]*\[\]/) {
                    print "endpoints:"
                    next
                }
            }
            print $0
        }
        END {
            if (!inserted) {
                printf "\n%s", snippet
            }
        }
    ' "$src_cfg" > "$dst_cfg"
}

render_endpoint_yaml() {
    local eff_conn_num="$1" include_overrides="$2"
    local esc_name esc_server esc_psk esc_sni
    esc_name="$(yaml_escape "$NODE_NAME")"
    esc_server="$(yaml_escape "$SERVER_ADDR")"
    esc_psk="$(yaml_escape "$PSK")"
    esc_sni="$(yaml_escape "$SNI")"

    cat <<EOF
  - name: "${esc_name}"
    server_addr: "${esc_server}"
EOF
    if [ "$include_overrides" = "true" ]; then
        if [ "$SERVER_PORTS_SET" = "true" ]; then
            local ep_sp_yaml
            ep_sp_yaml="$(format_port_list_yaml "$SERVER_PORTS")"
            if [ -n "$ep_sp_yaml" ]; then
                echo "    server_ports: ${ep_sp_yaml}"
            fi
        fi
        if [ "$PSK_SET" = "true" ] && [ -n "$PSK" ]; then
            echo "    psk: \"${esc_psk}\""
        fi
        if [ "$CIPHER_SET" = "true" ]; then
            echo "    cipher: ${CIPHER}"
        fi
        if [ "$TRANSPORT_SET" = "true" ]; then
            echo "    transport: ${TRANSPORT}"
        fi
        if [ "$STRIPE_SET" = "true" ]; then
            if [ "$STRIPE_CONNS" != "auto" ] && [ "$STRIPE_CONNS" != "0" ]; then
                echo "    conn_num: ${eff_conn_num}"
                echo "    stripe_conns: ${STRIPE_CONNS}"
            else
                echo "    stripe_conns: auto"
            fi
        fi
        if [ "$SNI_SET" = "true" ] || [ "$FINGERPRINT_SET" = "true" ] || [ "$NO_TLS_SET" = "true" ]; then
            echo "    tls:"
            echo "      enabled: ${TLS_ENABLED}"
            [ "$SNI_SET" = "true" ] && echo "      sni: \"${esc_sni}\""
            [ "$FINGERPRINT_SET" = "true" ] && echo "      fingerprint: ${FINGERPRINT}"
        fi
        if [ "$KCP_MODE_SET" = "true" ] || [ "$MTU_SET" = "true" ] || [ "$WND_SET" = "true" ] || [ "$FEC_EXPLICIT" = "true" ] || [ "$BANDWIDTH_SET" = "true" ]; then
            echo "    kcp:"
            [ "$KCP_MODE_SET" = "true" ] && echo "      mode: ${KCP_MODE}"
            [ "$MTU_SET" = "true" ] && echo "      mtu: ${MTU}"
            if [ "$WND_SET" = "true" ]; then
                echo "      sndwnd: ${WND}"
                echo "      rcvwnd: ${WND}"
            fi
            if [ "$FEC_EXPLICIT" = "true" ]; then
                echo "      data_shards: ${DATA_SHARDS}"
                echo "      parity_shards: ${PARITY_SHARDS}"
                if [ "$DATA_SHARDS" = "0" ] && [ "$PARITY_SHARDS" = "0" ]; then
                    echo "      auto_fec: false"
                fi
            fi
            [ "$BANDWIDTH_SET" = "true" ] && echo "      bandwidth_mbps: ${BANDWIDTH_MBPS}"
        fi
    fi
    if [ -n "$VLESS_PORT" ]; then
        cat <<EOF
    vless:
      listen: "0.0.0.0:${VLESS_PORT}"
      uuid: "${VLESS_UUID}"
EOF
    fi
    if [ -n "$SOCKS5_PORT" ]; then
        cat <<EOF
    socks5:
      listen: "0.0.0.0:${SOCKS5_PORT}"
EOF
    fi
    if [ -n "$HTTP_PORT" ]; then
        cat <<EOF
    http:
      listen: "127.0.0.1:${HTTP_PORT}"
EOF
    fi
}

deploy_client() {
    configure_deploy_mode
    parse_fec

    local need_fw="true"
    if [ "$DEPLOY_UNPRIVILEGED" = "true" ] || [ "$TRANSPORT" = "udp" ] || [ "$TRANSPORT" = "xhttp" ]; then
        need_fw="false"
    fi

    if [ "$DEPLOY_UNPRIVILEGED" = "true" ]; then
        info "Client mode: zero-privilege user deployment (transport=${TRANSPORT}, no root/firewall changes; bin=${INSTALL_BIN}, cfg=${CONFIG_DIR})"
    elif [ "$need_fw" = "false" ]; then
        info "Client mode: privileged system service with zero-privilege transport=${TRANSPORT} (skipping firewall rules)"
    else
        info "Client mode: privileged system service (transport=${TRANSPORT}: Fake-TCP preferred with auto fallback)"
    fi

    if [ "$need_fw" = "true" ]; then
        validate_explicit_interfaces client
    fi

    local cfg_file="$CONFIG_DIR/client.yaml"
    if [ "$APPEND_MODE" = "false" ] && [ -f "$cfg_file" ] && [ "$NON_INTERACTIVE" != "true" ] && [ -t 0 ]; then
        read -rp "Existing client config found at ${cfg_file}. Append new server instead of overwriting? [Y/n]: " append_ans
        case "${append_ans:-Y}" in
            [nN]|[nN][oO]) ;;
            *) APPEND_MODE="true" ;;
        esac
    fi
    if [ "$APPEND_MODE" = "true" ] && [ ! -f "$cfg_file" ]; then
        info "No existing ${cfg_file} found; creating a new client config."
        APPEND_MODE="false"
    fi
    if [ "$APPEND_MODE" = "true" ] && [ "$INTERFACE_SET" = "true" ]; then
        warn "--interface is a top-level setting in client.yaml and is not modified during --append; edit top-level 'interface:' directly if needed."
    fi
    if [ "$need_fw" = "true" ]; then
        resolve_client_interface
    fi

    if [ "$APPEND_MODE" = "true" ] && [ -z "$BINARY_PATH" ] && [ -x "$INSTALL_BIN" ]; then
        ok "Using existing binary at $INSTALL_BIN"
    else
        install_binary
    fi
    local fw=""
    if [ "$need_fw" = "true" ]; then
        fw="$(detect_fw_backend_optional)"
        if [ -z "$fw" ]; then
            if [ "$REQUEST_FAKETCP" = "true" ]; then
                fatal "Neither nftables nor iptables/ip6tables found. Install nftables or iptables first."
            fi
            warn "Neither nftables nor iptables/ip6tables found; skipping Fake-TCP firewall setup (client will auto-fallback to udp-h3masq/xhttp)."
            need_fw="false"
        fi
    fi

    local interactive_wizard="false"
    if [ -z "$SERVER_ADDR" ]; then
        if [ "$NON_INTERACTIVE" = "true" ]; then
            fatal "--server <ip:port> is required in client mode"
        fi
        interactive_wizard="true"
        read -rp "Remote Fake-TCP server (IPv4:Port or [IPv6]:Port): " SERVER_ADDR
    fi
    if [ -z "$PSK" ]; then
        if [ "$APPEND_MODE" = "true" ] && has_top_level_psk "$cfg_file"; then
            if [ "$interactive_wizard" = "true" ] && [ -t 0 ]; then
                read -rp "Pre-shared key (PSK) (Enter to inherit existing top-level PSK): " PSK
                [ -n "$PSK" ] && PSK_SET="true"
            else
                info "No --psk provided; new endpoint will inherit top-level PSK from ${cfg_file}."
            fi
        else
            if [ "$NON_INTERACTIVE" = "true" ]; then
                fatal "--psk <secret> is required in client mode"
            fi
            interactive_wizard="true"
            read -rp "Pre-shared key (PSK): " PSK
            [ -n "$PSK" ] && PSK_SET="true"
        fi
    fi
    [ -n "$SERVER_ADDR" ] || fatal "Server address cannot be empty"
    if [ "$APPEND_MODE" != "true" ] || ! has_top_level_psk "$cfg_file"; then
        [ -n "$PSK" ] || fatal "PSK cannot be empty"
    fi

    if [ "$interactive_wizard" = "true" ] && [ "$SERVER_PORTS_SET" != "true" ] && [ -t 0 ]; then
        read -rp "Extra server ports/ranges for multi-port ECMP hunting (e.g. 40443; Enter to skip): " sp_in
        if [ -n "$sp_in" ]; then
            SERVER_PORTS="$sp_in"
            SERVER_PORTS_SET="true"
        fi
    fi
    if [ "$interactive_wizard" = "true" ] && [ "$BANDWIDTH_SET" != "true" ] && [ -t 0 ]; then
        read -rp "Brutal target bandwidth Mbps (Enter to skip, default: ${BANDWIDTH_MBPS}): " bw_in
        if [ -n "$bw_in" ]; then
            BANDWIDTH_MBPS="$bw_in"
            BANDWIDTH_SET="true"
        fi
    fi
    if [ "$interactive_wizard" = "true" ] && [ "$STRIPE_SET" != "true" ] && [ -t 0 ]; then
        read -rp "Single-stream multi-pipe striping [auto|1..8] (Enter for default: auto): " st_in
        if [ -n "$st_in" ]; then
            STRIPE_CONNS="$st_in"
            STRIPE_SET="true"
        fi
    fi
    [[ "$BANDWIDTH_MBPS" =~ ^[0-9]+$ ]] || fatal "Invalid --bandwidth-mbps '$BANDWIDTH_MBPS' (must be integer >= 0)"
    if [ "$STRIPE_CONNS" = "0" ]; then
        STRIPE_CONNS="auto"
    fi
    if [ "$STRIPE_CONNS" != "auto" ]; then
        [[ "$STRIPE_CONNS" =~ ^[0-9]+$ ]] && [ "$STRIPE_CONNS" -ge 1 ] && [ "$STRIPE_CONNS" -le 8 ] || fatal "Invalid --stripe-conns '$STRIPE_CONNS' (must be auto or 0..8)"
    fi
    if [ -z "$VLESS_PORT" ] && [ -z "$SOCKS5_PORT" ] && [ -z "$HTTP_PORT" ]; then
        fatal "At least one inbound (--vless-port, --socks5-port, or --http-port) must be enabled"
    fi
    [ -n "$VLESS_PORT" ] && validate_port_num "VLESS" "$VLESS_PORT"
    [ -n "$SOCKS5_PORT" ] && validate_port_num "SOCKS5" "$SOCKS5_PORT"
    [ -n "$HTTP_PORT" ] && validate_port_num "HTTP" "$HTTP_PORT"
    [ -n "$CLASH_PORT" ] && validate_port_num "Clash provider" "$CLASH_PORT"

    local eff_conn_num=1
    if [ "$STRIPE_CONNS" != "auto" ] && [ "$STRIPE_CONNS" -gt 1 ]; then
        eff_conn_num="$STRIPE_CONNS"
    fi

    mkdir -p "$CONFIG_DIR"
    local tmp_cfg="${cfg_file}.tmp.$$"
    local snippet_file="${cfg_file}.snippet.$$"
    trap 'rm -f "$tmp_cfg" "$snippet_file"' RETURN

    local summary_clash_port="$CLASH_PORT"
    if [ "$APPEND_MODE" = "true" ]; then
        if ! has_endpoints_section "$cfg_file"; then
            fatal "Existing ${cfg_file} has no 'endpoints:' section; migrate it to endpoints list format first (see configs/client.clash-multi.example.yaml) or run without --append to overwrite."
        fi

        local used_ports used_names
        used_ports="$(extract_used_ports "$cfg_file")"
        used_names="$(extract_endpoint_names "$cfg_file")"

        if name_is_used "$NODE_NAME" "$used_names"; then
            if [ "$NODE_NAME_SET" = "true" ]; then
                fatal "Endpoint name '${NODE_NAME}' already exists in ${cfg_file}; specify a unique --name."
            fi
            local base_name="$NODE_NAME" idx=2
            while name_is_used "${base_name}-${idx}" "$used_names"; do
                idx=$((idx + 1))
            done
            NODE_NAME="${base_name}-${idx}"
            info "Auto-assigned unique node name: ${NODE_NAME}"
        fi

        if [ -n "$VLESS_PORT" ]; then
            if port_is_used "$VLESS_PORT" "$used_ports"; then
                if [ "$VLESS_PORT_SET" = "true" ]; then
                    fatal "VLESS port ${VLESS_PORT} is already in use in ${cfg_file}; specify another --vless-port or omit it to auto-assign."
                fi
                VLESS_PORT="$(next_free_port "$VLESS_PORT" "$used_ports")"
                info "Auto-assigned free VLESS port: ${VLESS_PORT}"
            fi
            used_ports="${used_ports}"$'\n'"${VLESS_PORT}"
        fi
        if [ -n "$SOCKS5_PORT" ]; then
            if port_is_used "$SOCKS5_PORT" "$used_ports"; then
                fatal "SOCKS5 port ${SOCKS5_PORT} is already in use in ${cfg_file}; specify another --socks5-port."
            fi
            used_ports="${used_ports}"$'\n'"${SOCKS5_PORT}"
        fi
        if [ -n "$HTTP_PORT" ]; then
            if port_is_used "$HTTP_PORT" "$used_ports"; then
                fatal "HTTP port ${HTTP_PORT} is already in use in ${cfg_file}; specify another --http-port."
            fi
            used_ports="${used_ports}"$'\n'"${HTTP_PORT}"
        fi

        if [ -n "$VLESS_PORT" ] && [ -z "$VLESS_UUID" ]; then
            VLESS_UUID="$(gen_uuid)"
        fi

        render_endpoint_yaml "$eff_conn_num" "true" > "$snippet_file"
        append_endpoint_to_yaml "$cfg_file" "$snippet_file" "$tmp_cfg"

        local existing_cp_listen existing_cp_host
        existing_cp_listen="$(extract_clash_provider_field "$cfg_file" "listen")"
        existing_cp_host="$(extract_clash_provider_field "$cfg_file" "public_host")"
        if [ -n "$existing_cp_listen" ]; then
            summary_clash_port="${existing_cp_listen##*:}"
        else
            summary_clash_port=""
        fi
        if [ -z "$PUBLIC_HOST" ] && [ -n "$existing_cp_host" ]; then
            PUBLIC_HOST="$existing_cp_host"
        fi
    else
        if [ -z "$PUBLIC_HOST" ]; then
            PUBLIC_HOST="$(detect_local_ipv4)"
            if [ -z "$PUBLIC_HOST" ] && [ -n "$INTERFACE" ]; then
                PUBLIC_HOST="$(iface_ipv4 "$INTERFACE")"
            fi
            [ -n "$PUBLIC_HOST" ] || PUBLIC_HOST="127.0.0.1"
        fi
        if [ -n "$VLESS_PORT" ] && [ -z "$VLESS_UUID" ]; then
            VLESS_UUID="$(gen_uuid)"
        fi

        local esc_psk esc_sni esc_pub
        esc_psk="$(yaml_escape "$PSK")"
        esc_sni="$(yaml_escape "$SNI")"
        esc_pub="$(yaml_escape "$PUBLIC_HOST")"
        {
            cat <<EOF
mode: client
psk: "${esc_psk}"
cipher: ${CIPHER}
transport: ${TRANSPORT}
EOF
            local top_sp_yaml
            top_sp_yaml="$(format_port_list_yaml "$SERVER_PORTS")"
            if [ -n "$top_sp_yaml" ]; then
                echo "server_ports: ${top_sp_yaml}"
            fi
            if [ -n "$INTERFACE" ]; then
                echo "interface: \"$(yaml_escape "$INTERFACE")\""
            fi
            cat <<EOF
verify_checksum: true
keepalive_interval: 20s
conn_num: ${eff_conn_num}
EOF
            if [ "$STRIPE_SET" = "true" ] && [ "$STRIPE_CONNS" != "auto" ]; then
                echo "stripe_conns: ${STRIPE_CONNS}"
            fi
            cat <<EOF

tls:
  enabled: ${TLS_ENABLED}
  sni: "${esc_sni}"
  alpn: ["h2", "http/1.1"]
  fingerprint: ${FINGERPRINT}

kcp:
  mode: ${KCP_MODE}
  mtu: ${MTU}
  sndwnd: ${WND}
  rcvwnd: ${WND}
  data_shards: ${DATA_SHARDS}
  parity_shards: ${PARITY_SHARDS}
  auto_fec: true
  bandwidth_mbps: ${BANDWIDTH_MBPS}
  brutal_max_loss: ${BRUTAL_MAX_LOSS}
  brutal_burst_kb: ${BRUTAL_BURST_KB}
EOF
            if [ -n "$CLASH_PORT" ]; then
                cat <<EOF

clash_provider:
  listen: "0.0.0.0:${CLASH_PORT}"
  public_host: "${esc_pub}"
EOF
            fi
            echo ""
            echo "endpoints:"
            render_endpoint_yaml "$eff_conn_num" "false"
        } > "$tmp_cfg"
    fi

    if [ -z "$PUBLIC_HOST" ]; then
        PUBLIC_HOST="$(detect_local_ipv4)"
        if [ -z "$PUBLIC_HOST" ] && [ -n "$INTERFACE" ]; then
            PUBLIC_HOST="$(iface_ipv4 "$INTERFACE")"
        fi
        [ -n "$PUBLIC_HOST" ] || PUBLIC_HOST="127.0.0.1"
    fi

    # Pre-flight validate the resulting config before touching the live client.yaml
    if ! val_err="$("$INSTALL_BIN" firewall-rules -c "$tmp_cfg" --mode client --os linux --backend "${fw:-nftables}" 2>&1 >/dev/null)"; then
        fatal "Generated client config failed validation (existing config untouched): ${val_err}"
    fi

    if [ -f "$cfg_file" ]; then
        cp "$cfg_file" "${cfg_file}.bak.$(date +%s)"
    fi
    mv "$tmp_cfg" "$cfg_file"
    chmod 0600 "$cfg_file"

    if [ "$DEPLOY_UNPRIVILEGED" = "true" ]; then
        start_user_service "kot-client" "$CLIENT_UNIT" "client" "KCP-over-TCP Zero-Privilege User Client" \
            "$INSTALL_BIN" client -c "$cfg_file" --auto-firewall=false --stats-interval 60s
    else
        if [ "$APPEND_MODE" != "true" ] || [ ! -f "$CLIENT_UNIT" ]; then
            local fw_args=""
            if [ "$need_fw" = "false" ]; then
                fw_args=" --auto-firewall=false"
            elif [ "$FW_BACKEND" != "auto" ]; then
                fw_args=" --firewall-backend ${FW_BACKEND}"
            fi
            cat > "$CLIENT_UNIT" <<EOF
[Unit]
Description=KCP-over-FakeTCP VLESS/SOCKS5 & OpenClash Gateway Client
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_BIN} client -c ${cfg_file}${fw_args} --stats-interval 60s
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
            systemctl daemon-reload
        fi

        systemctl enable kot-client
        systemctl restart kot-client
        sleep 1
        systemctl is-active --quiet kot-client || {
            journalctl -u kot-client -n 20 --no-pager >&2
            fatal "kot-client failed to start."
        }
    fi

    echo ""
    if [ "$APPEND_MODE" = "true" ]; then
        ok "Appended endpoint '${NODE_NAME}' and restarted kot-client!"
    else
        ok "KCP-over-FakeTCP Client deployed and running!"
    fi
    echo "------------------------------------------------------------------"
    echo "  Node Name     : ${NODE_NAME}"
    echo "  Remote Server : ${SERVER_ADDR}"
    [ -n "$SERVER_PORTS" ] && echo "  Server Ports  : ${SERVER_PORTS}"
    [ -n "$INTERFACE" ]   && echo "  Interface     : ${INTERFACE}"
    [ -n "$VLESS_PORT" ]  && echo "  VLESS Inbound : ${PUBLIC_HOST}:${VLESS_PORT} (UUID: ${VLESS_UUID})"
    [ -n "$SOCKS5_PORT" ] && echo "  SOCKS5 Inbound: ${PUBLIC_HOST}:${SOCKS5_PORT}"
    [ -n "$HTTP_PORT" ]   && echo "  HTTP Inbound  : http://127.0.0.1:${HTTP_PORT}"
    [ -n "$summary_clash_port" ] && echo "  OpenClash URL : http://${PUBLIC_HOST}:${summary_clash_port}/proxies.yaml"
    echo "  Config        : ${cfg_file}"
    echo "------------------------------------------------------------------"
    if [ -n "$summary_clash_port" ]; then
        echo "OpenClash proxy-provider YAML:"
        "$INSTALL_BIN" clash-provider -c "$cfg_file" --host "$PUBLIC_HOST"
    fi
}

show_status() {
    if [ "$(id -u)" -ne 0 ] || [ "$UNPRIVILEGED" = "true" ]; then
        apply_user_paths
        if [ -x "$INSTALL_BIN" ]; then
            echo "=== Binary Version (user mode) ==="
            "$INSTALL_BIN" --version 2>/dev/null || true
        fi
        local found_any="false"
        local entry svc_name unit_path pid_name pid
        for entry in "kot-server:${SERVER_UNIT}:server" "kot-client:${CLIENT_UNIT}:client"; do
            IFS=':' read -r svc_name unit_path pid_name <<< "$entry"
            if [ -f "$unit_path" ] && has_user_systemd; then
                found_any="true"
                echo "=== ${svc_name} (systemd --user) ==="
                systemctl --user status "$svc_name" --no-pager -l | head -n 12 || true
                journalctl --user -u "$svc_name" -n 8 --no-pager || true
            elif [ -f "${USER_STATE_DIR}/${pid_name}.pid" ]; then
                found_any="true"
                pid="$(cat "${USER_STATE_DIR}/${pid_name}.pid" 2>/dev/null || true)"
                echo "=== ${svc_name} (background user process) ==="
                if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
                    ok "Running (PID=${pid})"
                else
                    warn "Not running (stale pidfile: ${USER_STATE_DIR}/${pid_name}.pid)"
                fi
                if [ -f "${USER_STATE_DIR}/${pid_name}.log" ]; then
                    tail -n 15 "${USER_STATE_DIR}/${pid_name}.log" || true
                fi
            fi
        done
        if [ "$found_any" != "true" ]; then
            warn "No user-mode kot instance found under ${CONFIG_DIR} / ${USER_STATE_DIR}."
        fi
        if [ -f "$CONFIG_DIR/client.yaml" ] && [ -x "$INSTALL_BIN" ]; then
            echo "=== OpenClash Provider YAML ==="
            "$INSTALL_BIN" clash-provider -c "$CONFIG_DIR/client.yaml" || true
        fi
        return 0
    fi

    if [ -x "$INSTALL_BIN" ]; then
        echo "=== Binary Version ==="
        "$INSTALL_BIN" --version 2>/dev/null || true
    fi
    for svc in kot-server kot-client; do
        if systemctl list-unit-files | grep -q "^${svc}.service"; then
            echo "=== ${svc} ==="
            systemctl status "$svc" --no-pager -l | head -n 12 || true
            journalctl -u "$svc" -n 8 --no-pager || true
        fi
    done
    if command -v nft >/dev/null 2>&1; then
        echo "=== nftables (inet kot_share / kot) ==="
        nft list table inet kot_share 2>/dev/null || true
        nft list table inet kot 2>/dev/null || echo "(kot not present)"
    fi
    if [ -f "$CONFIG_DIR/client.yaml" ] && [ -x "$INSTALL_BIN" ]; then
        echo "=== OpenClash Provider YAML ==="
        "$INSTALL_BIN" clash-provider -c "$CONFIG_DIR/client.yaml" || true
    fi
}

do_uninstall() {
    if [ "$(id -u)" -ne 0 ] || [ "$UNPRIVILEGED" = "true" ]; then
        apply_user_paths
        info "Stopping and removing user-mode kot server/client..."
        stop_user_service "kot-server" "$SERVER_UNIT" "server"
        stop_user_service "kot-client" "$CLIENT_UNIT" "client"
        rm -rf "$CONFIG_DIR" "$USER_STATE_DIR"
        rm -f "$INSTALL_BIN"
        ok "Uninstalled user-mode kot cleanly."
        return 0
    fi

    require_root
    info "Stopping and removing kot systemd services..."
    for svc in kot-server kot-client; do
        systemctl disable --now "$svc" 2>/dev/null || true
    done
    rm -f "$SERVER_UNIT" "$CLIENT_UNIT"
    systemctl daemon-reload
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet kot_share 2>/dev/null || true
        nft delete table inet kot 2>/dev/null || true
        nft delete table inet kot_tproxy 2>/dev/null || true
        nft delete table inet kcp_over_tcp_share 2>/dev/null || true
        nft delete table inet kcp_over_tcp 2>/dev/null || true
        nft delete table inet kcp_over_tcp_tproxy 2>/dev/null || true
    fi
    rm -rf "$CONFIG_DIR"
    rm -f "$INSTALL_BIN"
    ok "Uninstalled kot cleanly."
}

# Parse CLI arguments
if [ $# -eq 0 ]; then
    usage
    exit 0
fi

ACTION="$1"
shift

if [ "$ACTION" = "bench" ]; then
    bench_script="$(find_bench_script)" || fatal "bench-bandwidth.sh not found next to deploy.sh"
    exec bash "$bench_script" "$@"
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --port)           PORT="$2"; PORT_SET="true"; shift 2 ;;
        --listen-ports)   LISTEN_PORTS="$2"; LISTEN_PORTS_SET="true"; shift 2 ;;
        --share-port)     SHARE_PORT="true"; shift ;;
        --no-share-port)  SHARE_PORT="false"; shift ;;
        --queue-num)      SHARE_QUEUE_NUM="$2"; shift 2 ;;
        --listen-ip)      LISTEN_IP="$2"; shift 2 ;;
        --server)         SERVER_ADDR="$2"; shift 2 ;;
        --server-ports)   SERVER_PORTS="$2"; SERVER_PORTS_SET="true"; shift 2 ;;
        --psk)            PSK="$2"; PSK_SET="true"; shift 2 ;;
        --cipher)         CIPHER="$2"; CIPHER_SET="true"; shift 2 ;;
        --transport)
            TRANSPORT="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            TRANSPORT_SET="true"
            [ "$TRANSPORT" = "faketcp" ] && REQUEST_FAKETCP="true"
            shift 2 ;;
        --require-faketcp) REQUEST_FAKETCP="true"; TRANSPORT="faketcp"; TRANSPORT_SET="true"; shift ;;
        --unprivileged)   UNPRIVILEGED="true"; shift ;;
        --sni)            SNI="$2"; SNI_SET="true"; shift 2 ;;
        --fingerprint)    FINGERPRINT="$2"; FINGERPRINT_SET="true"; shift 2 ;;
        --no-tls)         TLS_ENABLED="false"; NO_TLS_SET="true"; shift ;;
        --kcp-mode)       KCP_MODE="$2"; KCP_MODE_SET="true"; shift 2 ;;
        --mtu)            MTU="$2"; MTU_SET="true"; shift 2 ;;
        --wnd)            WND="$2"; WND_SET="true"; shift 2 ;;
        --fec)            FEC="$2"; FEC_EXPLICIT="true"; shift 2 ;;
        --bandwidth-mbps|--bandwidth)
            if [ "$2" = "auto" ]; then
                AUTO_BANDWIDTH="true"
            else
                BANDWIDTH_MBPS="$2"
                BANDWIDTH_SET="true"
            fi
            shift 2 ;;
        --auto-bandwidth|--bench-bandwidth) AUTO_BANDWIDTH="true"; shift ;;
        --bench-detailed) BENCH_DETAILED="true"; shift ;;
        --no-bench)       SKIP_BENCH="true"; shift ;;
        --stripe-conns|--stripe)      STRIPE_CONNS="$2"; STRIPE_SET="true"; shift 2 ;;
        --name)           NODE_NAME="$2"; NODE_NAME_SET="true"; shift 2 ;;
        --vless-port)     VLESS_PORT="$2"; VLESS_PORT_SET="true"; shift 2 ;;
        --uuid)           VLESS_UUID="$2"; shift 2 ;;
        --socks5-port)    SOCKS5_PORT="$2"; shift 2 ;;
        --http-port)      HTTP_PORT="$2"; shift 2 ;;
        --clash-port)     CLASH_PORT="$2"; CLASH_PORT_SET="true"; shift 2 ;;
        --public-host|--host) PUBLIC_HOST="$2"; shift 2 ;;
        --interface|--iface) INTERFACE="$2"; INTERFACE_SET="true"; shift 2 ;;
        --outbound-interface|--outbound-iface) OUTBOUND_INTERFACE="$2"; OUTBOUND_INTERFACE_SET="true"; shift 2 ;;
        --fw-backend)     FW_BACKEND="$2"; shift 2 ;;
        --binary)         BINARY_PATH="$2"; shift 2 ;;
        --no-cgo)           NO_CGO="true"; shift ;;
        --experimental-cgo|--fastcgo) warn "CGO/fastcgo pcap backend has been removed; using pure-Go zero-CGO static AF_PACKET."; NO_CGO="true"; shift ;;
        --non-interactive) NON_INTERACTIVE="true"; shift ;;
        --append|--add)   APPEND_MODE="true"; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                fatal "Unknown option: $1 (use --help)" ;;
    esac
done

case "$ACTION" in
    server)      deploy_server ;;
    client)      deploy_client ;;
    status)      show_status ;;
    uninstall)   do_uninstall ;;
    -h|--help|help) usage ;;
    *)           fatal "Unknown command: $ACTION (expected server|client|status|uninstall)" ;;
esac
