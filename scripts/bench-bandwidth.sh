#!/usr/bin/env bash
# kcp-over-tcp bandwidth sizing & single-thread inflection-point benchmark helper
# Modes:
#   server  - Run on VPS: measure real VPS upload port and calculate recommended kcp.bandwidth_mbps
#   probe   - Run on Client (read-only): measure RTT/loss + single-thread (1-stream) HTTPS speed
#   sweep   - Run on Client: automatically sweep bandwidth_mbps ladder to find cross-border inflection point
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC} $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}   $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
err()   { echo -e "${RED}[ERR]${NC}  $*" >&2; }

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Missing required command: $1"
    exit 1
  fi
}

usage() {
  cat <<'EOF'
Usage:
  bench-bandwidth.sh server [options]
  bench-bandwidth.sh probe  [options]
  bench-bandwidth.sh sweep  [options]

Modes:
  server   Run on your VPS to measure real upload port capacity (speedtest or zero-dependency
           curl upload to Cloudflare) and compute recommended kcp.bandwidth_mbps & stripe_conns.
           Options:
             --fec <d/p>          FEC ratio used in kcp-over-tcp (default: 10/3; use 0/0 to disable)
             --local-down <Mbps>  Optional: your local broadband download speed in Mbps
             --method <mode>      auto | speedtest | curl (default: auto)
             --upload-mb <N>      Upload payload MiB for curl fallback (default: 25)

  probe    Run on your client (read-only, never edits config) to measure RTT/loss and pure
           single-thread (1-stream) HTTPS download speed through a running proxy.
           Options:
             --proxy <url>        Required. e.g. socks5h://127.0.0.1:1080 or http://127.0.0.1:7890
             --server-ip <host>   Optional. VPS IP/domain for 15-packet ping RTT & loss check
             --size-mb <N>        Download size per run in MiB (default: 30)
             --runs <N>           Number of consecutive single-thread runs (default: 2)
             --max-time <sec>     Per-run curl timeout in seconds (default: 25)
             --url <url>          Custom HTTPS download URL (overrides --size-mb)

  sweep    Run on your Linux client to sweep a bandwidth_mbps ladder and automatically detect
           the cross-border inflection point (single-thread). Always backs up config and restores
           it on exit/Ctrl-C unless --apply is passed.
           NOTE: Because v1.2+ negotiates min(server_mbps, client_mbps), temporarily set your
           VPS server.yaml bandwidth_mbps high enough (e.g. 800) before sweeping high rates.
           Options:
             --proxy <url>        Required. Local SOCKS5/HTTP proxy bound to the target node
             --config <path>      Client YAML config (default: /etc/kcp-over-tcp/client.yaml)
             --endpoint <name>    Endpoint name inside multi-endpoint client.yaml (optional)
             --rates <csv>        Comma-separated Mbps ladder (default: 150,250,350,500,700)
             --size-mb <N>        Download size per run in MiB (default: 30)
             --runs <N>           Runs per rate step (default: 2)
             --max-time <sec>     Per-run curl timeout in seconds (default: 25)
             --service <name>     systemd service to restart (default: kcp-over-tcp-client)
             --wait <sec>         Seconds to wait after restart (default: 2.5)
             --apply              Write the winning optimal bandwidth_mbps into --config

Examples:
  # 1) On VPS: measure upload port & get recommended bandwidth_mbps
  ./scripts/bench-bandwidth.sh server --fec 10/3 --local-down 500

  # 2) On Client (read-only): test live single-thread HTTPS speed
  ./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

  # 3) On Client: auto-sweep inflection point on a 1G VPS
  sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --rates "200,300,400,600,800"
EOF
}

round10() {
  awk -v v="$1" 'BEGIN { r = int((v + 5) / 10) * 10; if (r < 50) r = 50; printf "%d", r }'
}

# ==============================================================================
# Mode 1: server (VPS upload port measurement + sizing recommendation)
# ==============================================================================
measure_upload_curl() {
  local mb="$1"
  local sum="0" ok_n="0"
  local tmp_zero="/tmp/.kcp_bw_up_$$.bin"
  trap 'rm -f "$tmp_zero"' RETURN
  dd if=/dev/zero of="$tmp_zero" bs=1M count="$mb" status=none

  for i in 1 2; do
    local bps
    bps=$(curl -4 -s -o /dev/null --max-time 25 \
      -X POST --data-binary @"$tmp_zero" \
      -H "Content-Type: application/octet-stream" \
      -w '%{speed_upload}' \
      "https://speed.cloudflare.com/__up" 2>/dev/null || echo "0")
    local mbps
    mbps=$(awk -v b="$bps" 'BEGIN { printf "%.1f", (b * 8) / 1000000 }')
    info "  curl upload run #${i} (${mb} MiB -> Cloudflare): ${mbps} Mbps" >&2
    if awk -v m="$mbps" 'BEGIN{exit !(m > 1)}'; then
      sum=$(awk -v a="$sum" -v b="$mbps" 'BEGIN { printf "%.2f", a + b }')
      ok_n=$(( ok_n + 1 ))
    fi
  done
  if (( ok_n > 0 )); then
    awk -v s="$sum" -v n="$ok_n" 'BEGIN { printf "%.1f", s / n }'
  else
    echo "0"
  fi
}

measure_upload_speedtest() {
  # Detect Ookla official CLI first (supports --format=json & --accept-license)
  if command -v speedtest >/dev/null 2>&1; then
    local ver
    ver=$(speedtest --version 2>&1 || true)
    if echo "$ver" | grep -qi "Ookla"; then
      info "Running Ookla speedtest CLI..." >&2
      local out
      out=$(speedtest --accept-license --accept-gdpr --format=json 2>/dev/null || true)
      if [[ -n "$out" ]] && echo "$out" | grep -q '"upload"'; then
        local up down srv
        up=$(echo "$out" | awk -F'"upload":\\{"bandwidth":' 'NF>1{split($2,a,","); printf "%.1f", (a[1]*8)/1000000}')
        down=$(echo "$out" | awk -F'"download":\\{"bandwidth":' 'NF>1{split($2,a,","); printf "%.1f", (a[1]*8)/1000000}')
        srv=$(echo "$out" | sed -n 's/.*"server":{[^}]*"name":"\([^"]*\)".*/\1/p')
        if [[ -n "$up" ]] && awk -v u="$up" 'BEGIN{exit !(u > 1)}'; then
          info "  Ookla server: ${srv:-nearest} | Download: ${down:-?} Mbps | Upload: ${up} Mbps" >&2
          echo "$up"
          return 0
        fi
      fi
    fi
  fi

  # Fallback to python speedtest-cli if installed
  if command -v speedtest-cli >/dev/null 2>&1; then
    info "Running speedtest-cli..." >&2
    local out
    out=$(speedtest-cli --simple 2>/dev/null || true)
    local up
    up=$(echo "$out" | awk '/Upload:/ {print $2}')
    local down
    down=$(echo "$out" | awk '/Download:/ {print $2}')
    if [[ -n "$up" ]] && awk -v u="$up" 'BEGIN{exit !(u > 1)}'; then
      info "  speedtest-cli | Download: ${down:-?} Mbps | Upload: ${up} Mbps" >&2
      echo "$up"
      return 0
    fi
  fi
  return 1
}

cmd_server() {
  local fec="10/3"
  local local_down=""
  local method="auto"
  local upload_mb="25"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --fec)        fec="$2"; shift 2 ;;
      --local-down) local_down="$2"; shift 2 ;;
      --method)     method="$2"; shift 2 ;;
      --upload-mb)  upload_mb="$2"; shift 2 ;;
      -h|--help)    usage; exit 0 ;;
      *)            err "Unknown option for server mode: $1"; exit 1 ;;
    esac
  done

  need_cmd curl
  need_cmd awk
  need_cmd dd

  local ds="${fec%%/*}"
  local ps="${fec##*/}"
  if ! [[ "$ds" =~ ^[0-9]+$ && "$ps" =~ ^[0-9]+$ ]]; then
    err "Invalid --fec value '$fec' (expected e.g. 10/3 or 0/0)"
    exit 1
  fi
  local fec_factor="1.00"
  if (( ds > 0 && ps > 0 )); then
    fec_factor=$(awk -v d="$ds" -v p="$ps" 'BEGIN { printf "%.2f", (d + p) / d }')
  fi

  echo -e "${BOLD}=== kcp-over-tcp Server Bandwidth Sizing Tool ===${NC}"
  info "FEC=${ds}/${ps} (FEC factor=${fec_factor}x) | Local downlink=${local_down:-not specified}"

  local vps_up=""
  if [[ "$method" == "speedtest" ]]; then
    vps_up=$(measure_upload_speedtest) || { err "speedtest CLI unavailable or failed; try --method curl"; exit 1; }
  elif [[ "$method" == "curl" ]]; then
    vps_up=$(measure_upload_curl "$upload_mb")
  else
    if ! vps_up=$(measure_upload_speedtest); then
      info "Ookla speedtest not found; falling back to zero-dependency curl upload test..."
      vps_up=$(measure_upload_curl "$upload_mb")
    fi
  fi

  if [[ -z "$vps_up" ]] || ! awk -v u="$vps_up" 'BEGIN{exit !(u > 1)}'; then
    err "Failed to measure VPS upload speed (got '${vps_up}'). Check outbound connectivity."
    exit 1
  fi

  local eff_port="$vps_up"
  if [[ -n "$local_down" ]] && [[ "$local_down" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    eff_port=$(awk -v a="$vps_up" -v b="$local_down" 'BEGIN { printf "%.1f", (a < b ? a : b) }')
  fi

  echo ""
  echo -e "${BOLD}--- Measurement & Recommendation ---${NC}"
  echo -e "  Measured VPS Upload Port : ${BOLD}${vps_up} Mbps${NC}"
  if [[ -n "$local_down" ]]; then
    echo -e "  Effective Bottleneck Cap : ${BOLD}${eff_port} Mbps${NC} (min(VPS up, Local down))"
  fi
  echo -e "  Wire Overhead Formula    : WireRate = bandwidth_mbps * ${fec_factor} * 1.08 / (1 - loss)"
  echo ""

  local is_large
  is_large=$(awk -v u="$vps_up" 'BEGIN { print (u > 350 ? 1 : 0) }')

  if [[ "$is_large" == "0" ]]; then
    # Small / hard-capped port VPS (<= 350 Mbps)
    local safe_bw clean_bw
    safe_bw=$(round10 "$(awk -v p="$eff_port" -v f="$fec_factor" 'BEGIN { printf "%.1f", p / (f * 1.08) }')")
    clean_bw=$(round10 "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.90 }')")
    ok "Detected small / hard-capped port VPS (<= 350 Mbps)."
    echo -e "  ${GREEN}Recommended (high-loss / strict hard-cap port, prevents policer collapse):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${safe_bw}${NC}   |   stripe_conns: ${BOLD}3${NC}   |   FEC: ${ds}/${ps}"
    echo -e "  ${CYAN}Alternative (clean low-loss line, e.g. CN2/BGP < 5% loss):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${clean_bw}${NC}   |   stripe_conns: ${BOLD}1${NC}   |   FEC: ${ds}/${ps}"
    echo ""
    echo "  Suggested deploy command:"
    echo "    sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec ${ds}/${ps} --bandwidth ${safe_bw}"
    echo "  Note: If Ookla auto-selected a distant test server, re-run with '--method curl' or use client 'sweep' mode."
  else
    # Large-port VPS (> 350 Mbps, e.g. 1G / 10G): cross-border route is almost always the real bottleneck
    local start_bw="350"
    if [[ -n "$local_down" ]] && awk -v l="$local_down" 'BEGIN{exit !(l < 400)}'; then
      start_bw=$(round10 "$(awk -v l="$local_down" 'BEGIN { printf "%.1f", l * 0.85 }')")
    fi
    warn "Detected large-port VPS (${vps_up} Mbps). DO NOT set bandwidth_mbps=${vps_up%.*}!"
    echo "  Local datacenter Speedtest only reflects the NIC port, NOT cross-border ISP capacity."
    echo "  Setting bandwidth_mbps too high floods border routers and cuts single-thread speed in half."
    echo ""
    echo -e "  ${GREEN}Recommended safe starting config:${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${start_bw} – 400${NC}   |   stripe_conns: ${BOLD}3${NC}   |   FEC: ${ds}/${ps}"
    echo ""
    echo "  To find your exact cross-border inflection point (e.g. 300 -> 400 -> 600 -> 800):"
    echo "    1. Temporarily set server bandwidth_mbps: 800 (so client negotiation isn't capped)."
    echo "    2. On your client machine, run:"
    echo "       sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --rates \"250,350,500,650,800\""
    echo "    3. Apply the winning inflection value to /etc/kcp-over-tcp/server.yaml."
  fi
}

# ==============================================================================
# Mode 2: probe (read-only client single-thread HTTPS test + ping)
# ==============================================================================
run_single_download() {
  local proxy="$1"
  local url="$2"
  local max_time="$3"
  local out
  out=$(curl -x "$proxy" -s -o /dev/null --connect-timeout 8 --max-time "$max_time" \
    -w '%{speed_download} %{size_download} %{time_total} %{http_code}' "$url" 2>/dev/null || echo "0 0 0 000")
  echo "$out"
}

cmd_probe() {
  local proxy=""
  local server_ip=""
  local size_mb="30"
  local runs="2"
  local max_time="25"
  local url=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --proxy)     proxy="$2"; shift 2 ;;
      --server-ip) server_ip="$2"; shift 2 ;;
      --size-mb)   size_mb="$2"; shift 2 ;;
      --runs)      runs="$2"; shift 2 ;;
      --max-time)  max_time="$2"; shift 2 ;;
      --url)       url="$2"; shift 2 ;;
      -h|--help)   usage; exit 0 ;;
      *)           err "Unknown option for probe mode: $1"; exit 1 ;;
    esac
  done

  if [[ -z "$proxy" ]]; then
    err "--proxy is required (e.g. --proxy socks5h://127.0.0.1:1080)"
    exit 1
  fi
  need_cmd curl
  need_cmd awk

  if [[ -z "$url" ]]; then
    local bytes=$(( size_mb * 1024 * 1024 ))
    url="https://speed.cloudflare.com/__down?bytes=${bytes}"
  fi

  echo -e "${BOLD}=== kcp-over-tcp Single-Thread (1-Stream) Probe ===${NC}"
  info "Proxy: ${proxy} | Runs: ${runs} | URL: ${url}"

  if [[ -n "$server_ip" ]] && command -v ping >/dev/null 2>&1; then
    info "Measuring ICMP RTT & loss to ${server_ip} (15 packets)..."
    local pout loss rtt
    pout=$(ping -c 15 -i 0.2 -W 2 "$server_ip" 2>&1 || true)
    loss=$(echo "$pout" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p')
    rtt=$(echo "$pout" | awk -F'/' '/rtt|round-trip/ {print $5}')
    echo -e "  ICMP RTT: ${BOLD}${rtt:-?} ms${NC} | ICMP Loss: ${BOLD}${loss:-?}%${NC}"
  fi

  local sum="0" peak="0" ok_runs="0"
  for (( i=1; i<=runs; i++ )); do
    local res spd sz tm code mbs mbps
    res=$(run_single_download "$proxy" "$url" "$max_time")
    read -r spd sz tm code <<< "$res"
    if awk -v s="${sz:-0}" 'BEGIN{exit !(s > 100000)}'; then
      mbs=$(awk -v b="$spd" 'BEGIN { printf "%.2f", b / 1048576 }')
      mbps=$(awk -v b="$spd" 'BEGIN { printf "%.0f", (b * 8) / 1000000 }')
      echo -e "  Run #${i}: ${BOLD}${mbs} MB/s${NC} (${mbps} Mbps) | downloaded=$(awk -v s="$sz" 'BEGIN{printf "%.1f", s/1048576}') MiB in ${tm}s (HTTP ${code})"
      sum=$(awk -v a="$sum" -v b="$mbs" 'BEGIN { printf "%.4f", a + b }')
      peak=$(awk -v a="$peak" -v b="$mbs" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
      ok_runs=$(( ok_runs + 1 ))
    else
      warn "  Run #${i}: FAILED (downloaded=${sz:-0}B, HTTP=${code:-000}, time=${tm:-0}s)"
    fi
    sleep 0.5
  done

  if (( ok_runs > 0 )); then
    local avg avg_mbps peak_mbps
    avg=$(awk -v s="$sum" -v n="$ok_runs" 'BEGIN { printf "%.2f", s / n }')
    avg_mbps=$(awk -v m="$avg" 'BEGIN { printf "%.0f", m * 8.388608 }')
    peak_mbps=$(awk -v m="$peak" 'BEGIN { printf "%.0f", m * 8.388608 }')
    echo ""
    ok "Single-Thread Summary: avg=${avg} MB/s (${avg_mbps} Mbps) | peak=${peak} MB/s (${peak_mbps} Mbps)"
  else
    err "All probe runs failed. Check --proxy address and tunnel connectivity."
    exit 1
  fi
}

# ==============================================================================
# Mode 3: sweep (automated client inflection-point detector)
# ==============================================================================
patch_yaml_bw() {
  local cfg="$1"
  local ep="$2"
  local bw="$3"
  awk -v ep="$ep" -v bw="$bw" '
    BEGIN { in_ep = 0; replaced = 0 }
    ep != "" {
      if ($0 ~ /^[[:space:]]*-[[:space:]]*name:[[:space:]]*/) {
        line = $0
        sub(/^[[:space:]]*-[[:space:]]*name:[[:space:]]*/, "", line)
        gsub(/^["'\'']|["'\''][[:space:]]*$/, "", line)
        in_ep = (line == ep ? 1 : 0)
      }
      if (in_ep && $0 ~ /^[[:space:]]*bandwidth_mbps:[[:space:]]*[0-9]+/) {
        sub(/bandwidth_mbps:[[:space:]]*[0-9]+/, "bandwidth_mbps: " bw)
        replaced = 1
      }
      print
      next
    }
    ep == "" {
      if (!replaced && $0 ~ /^[[:space:]]*bandwidth_mbps:[[:space:]]*[0-9]+/) {
        sub(/bandwidth_mbps:[[:space:]]*[0-9]+/, "bandwidth_mbps: " bw)
        replaced = 1
      }
      print
    }
    END { if (!replaced) exit 42 }
  ' "$cfg" > "${cfg}.bw_tmp" && mv -f "${cfg}.bw_tmp" "$cfg"
}

cmd_sweep() {
  local proxy=""
  local cfg="/etc/kcp-over-tcp/client.yaml"
  local endpoint=""
  local rates_csv="150,250,350,500,700"
  local size_mb="30"
  local runs="2"
  local max_time="25"
  local service="kcp-over-tcp-client"
  local wait_sec="2.5"
  local apply_win="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --proxy)    proxy="$2"; shift 2 ;;
      --config)   cfg="$2"; shift 2 ;;
      --endpoint) endpoint="$2"; shift 2 ;;
      --rates)    rates_csv="$2"; shift 2 ;;
      --size-mb)  size_mb="$2"; shift 2 ;;
      --runs)     runs="$2"; shift 2 ;;
      --max-time) max_time="$2"; shift 2 ;;
      --service)  service="$2"; shift 2 ;;
      --wait)     wait_sec="$2"; shift 2 ;;
      --apply)    apply_win="1"; shift ;;
      -h|--help)  usage; exit 0 ;;
      *)          err "Unknown option for sweep mode: $1"; exit 1 ;;
    esac
  done

  if [[ -z "$proxy" ]]; then
    err "--proxy is required (e.g. --proxy socks5h://127.0.0.1:1080)"
    exit 1
  fi
  if [[ ! -f "$cfg" ]]; then
    err "Config file not found: $cfg"
    exit 1
  fi
  if [[ $EUID -ne 0 ]]; then
    err "sweep mode needs root privileges to edit ${cfg} and restart ${service} (use sudo)."
    exit 1
  fi
  need_cmd curl
  need_cmd awk
  need_cmd systemctl

  if [[ -z "$endpoint" ]] && grep -qE '^[[:space:]]*endpoints:' "$cfg"; then
    warn "Multi-endpoint config detected without --endpoint; will update the first bandwidth_mbps entry."
    warn "Pass --endpoint <name> to target a specific endpoint inside endpoints[]."
  fi

  local backup="${cfg}.bak.sweep.$$"
  cp -a "$cfg" "$backup"
  local keep_winner="0"
  cleanup_sweep() {
    rm -f "${cfg}.bw_tmp"
    if [[ "$keep_winner" == "0" && -f "$backup" ]]; then
      mv -f "$backup" "$cfg"
      systemctl restart "$service" >/dev/null 2>&1 || true
      info "Restored original config (${cfg}) and restarted ${service}."
    else
      rm -f "$backup"
    fi
  }
  trap cleanup_sweep EXIT INT TERM

  local bytes=$(( size_mb * 1024 * 1024 ))
  local url="https://speed.cloudflare.com/__down?bytes=${bytes}"

  echo -e "${BOLD}=== kcp-over-tcp Inflection-Point Bandwidth Sweep (Single-Thread) ===${NC}"
  info "Config: ${cfg} | Endpoint: ${endpoint:-default} | Proxy: ${proxy}"
  info "Ladder: ${rates_csv} Mbps | ${runs}x ${size_mb} MiB HTTPS per step"
  warn "Reminder: v1.2+ negotiates min(server, client). Ensure server bandwidth_mbps >= max rate in ladder!"
  echo ""

  printf "%-12s | %-18s | %-12s | %-18s\n" "Target Mbps" "Runs (MB/s)" "Avg (MB/s)" "Peak (MB/s / Mbps)"
  printf "%s\n" "----------------------------------------------------------------------"

  IFS=',' read -ra RATES <<< "$rates_csv"
  local -a REC_RATES=()
  local -a REC_AVGS=()
  local best_avg="0"

  for rate in "${RATES[@]}"; do
    rate="${rate// /}"
    if ! [[ "$rate" =~ ^[0-9]+$ ]]; then
      warn "Skipping invalid rate: '$rate'"
      continue
    fi
    if ! patch_yaml_bw "$cfg" "$endpoint" "$rate"; then
      err "Could not find bandwidth_mbps in ${cfg} (endpoint='${endpoint}')."
      exit 1
    fi
    systemctl restart "$service"
    sleep "$wait_sec"

    local sum="0" peak="0" ok_n="0" run_str=""
    for (( r=1; r<=runs; r++ )); do
      local res spd sz tm code mbs
      res=$(run_single_download "$proxy" "$url" "$max_time")
      read -r spd sz tm code <<< "$res"
      if awk -v s="${sz:-0}" 'BEGIN{exit !(s > 100000)}'; then
        mbs=$(awk -v b="$spd" 'BEGIN { printf "%.2f", b / 1048576 }')
        sum=$(awk -v a="$sum" -v b="$mbs" 'BEGIN { printf "%.4f", a + b }')
        peak=$(awk -v a="$peak" -v b="$mbs" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
        ok_n=$(( ok_n + 1 ))
      else
        mbs="ERR"
      fi
      run_str="${run_str}${run_str:+, }${mbs}"
      sleep 0.4
    done

    local avg="0.00" peak_mbps="0"
    if (( ok_n > 0 )); then
      avg=$(awk -v s="$sum" -v n="$ok_n" 'BEGIN { printf "%.2f", s / n }')
      peak_mbps=$(awk -v m="$peak" 'BEGIN { printf "%.0f", m * 8.388608 }')
    fi
    printf "%-12s | %-18s | %-12s | %6.2f MB/s (%3s Mbps)\n" "${rate} Mbps" "$run_str" "${avg} MB/s" "$peak" "$peak_mbps"

    REC_RATES+=("$rate")
    REC_AVGS+=("$avg")
    best_avg=$(awk -v a="$best_avg" -v b="$avg" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
  done

  # Pick the lowest rate achieving >= 95% of peak average speed (true inflection point:
  # avoids over-provisioning on a flat plateau or past-peak drop).
  local winner_rate="" winner_avg="0.00"
  local thresh
  thresh=$(awk -v b="$best_avg" 'BEGIN { printf "%.2f", b * 0.95 }')
  for idx in "${!REC_RATES[@]}"; do
    if awk -v v="${REC_AVGS[$idx]}" -v t="$thresh" 'BEGIN { exit !(v >= t && v > 0) }'; then
      winner_rate="${REC_RATES[$idx]}"
      winner_avg="${REC_AVGS[$idx]}"
      break
    fi
  done

  echo ""
  if [[ -n "$winner_rate" ]]; then
    ok "Detected Optimal Inflection Point: bandwidth_mbps = ${BOLD}${winner_rate}${NC} (avg ${winner_avg} MB/s, >=95% of max ${best_avg} MB/s)"
    echo "  Apply 'bandwidth_mbps: ${winner_rate}' on BOTH your VPS (/etc/kcp-over-tcp/server.yaml) and client."
    if [[ "$apply_win" == "1" ]]; then
      patch_yaml_bw "$cfg" "$endpoint" "$winner_rate"
      systemctl restart "$service"
      keep_winner="1"
      ok "Applied bandwidth_mbps=${winner_rate} to ${cfg} and restarted ${service}."
    fi
  else
    err "No valid speed measurements collected; original config will be restored."
  fi
}

main() {
  if [[ $# -lt 1 ]]; then
    usage
    exit 1
  fi
  local mode="$1"
  shift
  case "$mode" in
    server)    cmd_server "$@" ;;
    probe)     cmd_probe "$@" ;;
    sweep)     cmd_sweep "$@" ;;
    -h|--help) usage ;;
    *)         err "Unknown mode: $mode"; usage; exit 1 ;;
  esac
}

main "$@"
