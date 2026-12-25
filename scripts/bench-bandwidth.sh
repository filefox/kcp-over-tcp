#!/usr/bin/env bash
# kcp-over-tcp lightweight bandwidth sizing & single-thread inflection-point helper
# Designed for both metered/pay-per-GB VPSes (~3-15 MiB per test) and 10M-10G links.
# Modes:
#   server  - Run on VPS: low-traffic upload probe (~3-13 MiB) + kcp.bandwidth_mbps recommendation
#   probe   - Run on Client (read-only): ~4 MiB single-thread (1-stream) HTTPS check + ping
#   sweep   - Run on Client: low-traffic ladder sweep with automatic early-stop on inflection point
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

All modes default to LOW-TRAFFIC settings to protect metered/pay-per-GB VPSes
and avoid saturating small-bandwidth (e.g. 20 Mbps) lossy links.

Modes:
  server   Run on your VPS to measure real upload port capacity and compute recommended
           kcp.bandwidth_mbps, stripe_conns, burst & FEC settings.
           Default uses adaptive HTTP/1.1 sustained upload (Expect: disabled, DNS/TCP/TLS
           handshake subtracted):
             - Small VPS (<=60 Mbps, e.g. 20M): 1x 3 MiB only (~3 MiB total!)
             - Medium/Large VPS (>60 Mbps): 3 MiB probe + 16 MiB burst-drain + 24 MiB
               steady-state upload (~43 MiB total) to bypass cloud NIC burst buckets and
               measure true sustained port speed without burning 300+ MiB on Ookla speedtest.
           Options:
             --fec <d/p>          FEC ratio used in kcp-over-tcp (default: 10/3; use 0/0 to save traffic)
             --local-down <Mbps>  Optional: your local broadband download speed in Mbps
             --method <mode>      curl (default, low traffic) | speedtest (opt-in, heavy traffic)
             --detailed           Detailed mode: uses Ookla speedtest if installed, else longer
                                  sustained curl upload (~90 MiB) for stricter port verification
             --upload-mb <N>      Initial curl upload payload MiB (default: 3)
             --interface <ifname> Bind outbound test traffic to a specific egress interface (alias: --outbound-interface)
             --out-env <path>     Write machine-readable BENCH_* recommendations to a file

  probe    Run on your client (read-only, never edits config) to measure RTT/loss and pure
           single-thread (1-stream) HTTPS download speed (~4 MiB default).
           Options:
             --proxy <url>        Required. e.g. socks5h://127.0.0.1:1080 or http://127.0.0.1:7890
             --server-ip <host>   Optional. VPS IP/domain for 10-packet ping RTT & loss check
             --size-mb <N>        Download size per run in MiB (default: 4)
             --runs <N>           Number of consecutive single-thread runs (default: 1)
             --max-time <sec>     Per-run curl timeout in seconds (default: 10)
             --url <url>          Custom HTTPS download URL (overrides --size-mb)

  sweep    Run on your Linux client to sweep a bandwidth_mbps ladder and automatically detect
           the inflection point (single-thread). Uses ~4 MiB/step and EARLY-STOPS as soon as
           speed plateaus or drops, saving metered traffic. Always backs up config and restores
           it on exit/Ctrl-C unless --apply is passed.
           NOTE: Because v1.2+ negotiates min(server_mbps, client_mbps), temporarily set your
           VPS server.yaml bandwidth_mbps >= max rate in ladder before sweeping higher rates.
           Options:
             --proxy <url>        Required. Local SOCKS5/HTTP proxy bound to the target node
             --config <path>      Client YAML config (default: /etc/kcp-over-tcp/client.yaml)
             --endpoint <name>    Endpoint name inside multi-endpoint client.yaml (optional)
             --preset <tier>      Preset ladder: small (10,14,18,24) | medium (60,110,160,220) | large (200,350,500,700)
             --rates <csv>        Custom comma-separated Mbps ladder (default: 15,30,60,120,250)
             --size-mb <N>        Download size per run in MiB (default: 4)
             --runs <N>           Runs per rate step (default: 1)
             --max-time <sec>     Per-run curl timeout in seconds (default: 10)
             --service <name>     systemd service to restart (default: kcp-over-tcp-client)
             --wait <sec>         Seconds to wait after restart (default: 2.0)
             --no-early-stop      Test every rate in ladder without stopping at plateau/drop
             --apply              Write the winning optimal bandwidth_mbps into --config

Examples:
  # 1) On VPS (~3 MiB traffic on small VPS, <=13 MiB on 1G VPS):
  ./scripts/bench-bandwidth.sh server --fec 10/3

  # 2) On Client (read-only, ~4 MiB traffic):
  ./scripts/bench-bandwidth.sh probe --server-ip 203.0.113.10 --proxy socks5h://127.0.0.1:1080

  # 3) On Client: lightweight inflection sweep for a 20M small-bandwidth VPS (~12-16 MiB total):
  sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --preset small

  # 4) On Client: inflection sweep for a 1G VPS (~16-24 MiB total):
  sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --preset large --size-mb 6
EOF
}

# Granular rounding that supports 10M-50M small VPSes accurately (min 5 Mbps).
round_bw() {
  awk -v v="$1" 'BEGIN {
    if (v <= 5) { printf "5"; exit }
    if (v < 30) { r = int(v + 0.5); if (r < 5) r = 5; printf "%d", r; exit }
    if (v < 80) { r = int((v + 2.5) / 5) * 5; printf "%d", r; exit }
    r = int((v + 5) / 10) * 10
    printf "%d", r
  }'
}

# ==============================================================================
# Mode 1: server (Low-traffic VPS upload port measurement + sizing advice)
# ==============================================================================
# Run a single HTTP/1.1 upload (with Expect: disabled to avoid 100-continue stalls) and
# measure pure post-handshake upload rate (time_total - time_pretransfer).
run_single_upload() {
  local mb="$1"
  local max_sec="${2:-15}"
  local iface="${3:-}"
  local tmp_zero="/tmp/.kcp_bw_up_$$.bin"
  trap 'rm -f "$tmp_zero"' RETURN
  dd if=/dev/zero of="$tmp_zero" bs=1M count="$mb" status=none

  local -a curl_iface=()
  if [[ -n "$iface" ]]; then
    curl_iface=(--interface "$iface")
  fi

  local raw sz tt tp
  raw=$(curl -4 "${curl_iface[@]}" --http1.1 -H "Expect:" -s -o /dev/null --connect-timeout 6 --max-time "$max_sec" \
    -X POST --data-binary @"$tmp_zero" \
    -H "Content-Type: application/octet-stream" \
    -w '%{size_upload} %{time_total} %{time_pretransfer}' \
    "https://speed.cloudflare.com/__up" 2>/dev/null || echo "0 0 0")
  read -r sz tt tp <<< "$raw"

  awk -v s="${sz:-0}" -v t="${tt:-0}" -v p="${tp:-0}" 'BEGIN {
    tx = t - p
    if (tx < 0.01) tx = (t > 0.01 ? t : 0.01)
    mbps = (s > 0 ? (s * 8) / (tx * 1000000) : 0)
    used_mib = s / 1048576
    printf "%.1f %.2f %.3f", mbps, used_mib, tx
  }'
}

# Outputs "<measured_mbps> <total_mib_used> <min_mbps> <max_mbps>" on stdout; progress goes to stderr.
measure_upload_curl_light() {
  local init_mb="$1"
  local detailed="${2:-0}"
  local iface="${3:-}"
  local drain_mb="16"
  local steady_hi="24"
  if [[ "$detailed" == "1" ]]; then
    init_mb="10"
    drain_mb="32"
    steady_hi="48"
  fi

  local mbps used_mib tx min_mbps max_mbps
  read -r mbps used_mib tx <<< "$(run_single_upload "$init_mb" 12 "$iface")"
  min_mbps="$mbps"
  max_mbps="$mbps"
  info "  [1/3] quick probe  (${used_mib} MiB in ${tx}s pure tx): ${mbps} Mbps" >&2

  # Small VPS (<= 60 Mbps, e.g. 20M-50M): 3 MiB already ran >0.4s past tiny bursts -> stop early!
  if [[ "$detailed" == "1" ]] || awk -v m="$mbps" 'BEGIN { exit !(m > 60) }'; then
    # Stage 2a: drain cloud hypervisor NIC burst bucket (typically 10-15 MB)
    local mbps_d used_d tx_d
    read -r mbps_d used_d tx_d <<< "$(run_single_upload "$drain_mb" 20 "$iface")"
    info "  [2/3] burst drain  (${used_d} MiB in ${tx_d}s pure tx): ${mbps_d} Mbps" >&2
    used_mib=$(awk -v a="$used_mib" -v b="$used_d" 'BEGIN { printf "%.2f", a + b }')
    if awk -v m="$mbps_d" 'BEGIN { exit !(m > 0.5) }'; then
      min_mbps=$(awk -v a="$min_mbps" -v b="$mbps_d" 'BEGIN { printf "%.1f", (b < a ? b : a) }')
      max_mbps=$(awk -v a="$max_mbps" -v b="$mbps_d" 'BEGIN { printf "%.1f", (b > a ? b : a) }')
    fi

    # Stage 2b: measure steady-state sustained port rate immediately after bucket drain
    local steady_mb="$steady_hi"
    if [[ "$detailed" != "1" ]] && awk -v m="$mbps_d" 'BEGIN { exit !(m <= 100) }'; then
      steady_mb="10"
    fi
    local mbps_s used_s tx_s
    read -r mbps_s used_s tx_s <<< "$(run_single_upload "$steady_mb" 25 "$iface")"
    info "  [3/3] steady-state (${used_s} MiB in ${tx_s}s pure tx): ${mbps_s} Mbps" >&2
    used_mib=$(awk -v a="$used_mib" -v b="$used_s" 'BEGIN { printf "%.2f", a + b }')
    if awk -v m="$mbps_s" 'BEGIN { exit !(m > 0.5) }'; then
      min_mbps=$(awk -v a="$min_mbps" -v b="$mbps_s" 'BEGIN { printf "%.1f", (b < a ? b : a) }')
      max_mbps=$(awk -v a="$max_mbps" -v b="$mbps_s" 'BEGIN { printf "%.1f", (b > a ? b : a) }')
    fi

    if awk -v m="$mbps_s" 'BEGIN { exit !(m > 1) }'; then
      mbps="$mbps_s"
    elif awk -v m="$mbps_d" 'BEGIN { exit !(m > 1) }'; then
      mbps="$mbps_d"
    fi
  fi

  echo "$mbps $used_mib $min_mbps $max_mbps"
}

measure_upload_speedtest() {
  local iface="${1:-}"
  local -a st_iface=()
  if [[ -n "$iface" ]]; then
    st_iface=("--interface=${iface}")
  fi
  if command -v speedtest >/dev/null 2>&1; then
    local ver
    ver=$(speedtest --version 2>&1 || true)
    if echo "$ver" | grep -qi "Ookla"; then
      warn "Running Ookla speedtest CLI (opt-in; may consume 100-400 MiB on fast ports)..." >&2
      local out
      out=$(speedtest --accept-license --accept-gdpr "${st_iface[@]}" --format=json 2>/dev/null || true)
      if [[ -n "$out" ]] && echo "$out" | grep -q '"upload"'; then
        local up down srv
        up=$(echo "$out" | awk -F'"upload":\\{"bandwidth":' 'NF>1{split($2,a,","); printf "%.1f", (a[1]*8)/1000000}')
        down=$(echo "$out" | awk -F'"download":\\{"bandwidth":' 'NF>1{split($2,a,","); printf "%.1f", (a[1]*8)/1000000}')
        srv=$(echo "$out" | sed -n 's/.*"server":{[^}]*"name":"\([^"]*\)".*/\1/p')
        if [[ -n "$up" ]] && awk -v u="$up" 'BEGIN{exit !(u > 1)}'; then
          info "  Ookla server: ${srv:-nearest} | Download: ${down:-?} Mbps | Upload: ${up} Mbps" >&2
          echo "$up n/a"
          return 0
        fi
      fi
    fi
  fi

  if command -v speedtest-cli >/dev/null 2>&1; then
    warn "Running speedtest-cli (opt-in)..." >&2
    local out up down
    out=$(speedtest-cli --simple 2>/dev/null || true)
    up=$(echo "$out" | awk '/Upload:/ {print $2}')
    down=$(echo "$out" | awk '/Download:/ {print $2}')
    if [[ -n "$up" ]] && awk -v u="$up" 'BEGIN{exit !(u > 1)}'; then
      info "  speedtest-cli | Download: ${down:-?} Mbps | Upload: ${up} Mbps" >&2
      echo "$up n/a"
      return 0
    fi
  fi
  return 1
}

cmd_server() {
  local fec="10/3"
  local local_down=""
  local method="curl"
  local detailed="0"
  local upload_mb="3"
  local out_env=""
  local iface=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --fec)        fec="$2"; shift 2 ;;
      --local-down) local_down="$2"; shift 2 ;;
      --method)     method="$2"; shift 2 ;;
      --detailed)   detailed="1"; shift ;;
      --upload-mb)  upload_mb="$2"; shift 2 ;;
      --interface|--outbound-interface) iface="$2"; shift 2 ;;
      --out-env)    out_env="$2"; shift 2 ;;
      -h|--help)    usage; exit 0 ;;
      *)            err "Unknown option for server mode: $1"; exit 1 ;;
    esac
  done

  if [[ -n "$iface" ]] && command -v ip >/dev/null 2>&1; then
    if ! ip link show dev "$iface" >/dev/null 2>&1; then
      err "Interface '$iface' not found."
      exit 1
    fi
  fi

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

  echo -e "${BOLD}=== kcp-over-tcp Lightweight Server Bandwidth Sizing Tool ===${NC}"
  info "FEC=${ds}/${ps} (FEC factor=${fec_factor}x) | Method=${method}$( (( detailed )) && echo " (detailed)" ) | Interface=${iface:-auto} | Local downlink=${local_down:-not specified}"

  local res="" vps_up="" used_mib="" min_run="" max_run=""
  if [[ "$method" == "speedtest" ]]; then
    res=$(measure_upload_speedtest "$iface") || { err "speedtest CLI unavailable or failed; use default --method curl"; exit 1; }
    read -r vps_up used_mib <<< "$res"
    min_run="$vps_up"; max_run="$vps_up"
  elif [[ "$detailed" == "1" ]]; then
    if res=$(measure_upload_speedtest "$iface"); then
      read -r vps_up used_mib <<< "$res"
      min_run="$vps_up"; max_run="$vps_up"
    else
      info "Ookla speedtest not found; running extended sustained curl test (~90 MiB)..."
      res=$(measure_upload_curl_light "$upload_mb" 1 "$iface")
      read -r vps_up used_mib min_run max_mbps_tmp <<< "$res"
      max_run="$max_mbps_tmp"
    fi
  else
    res=$(measure_upload_curl_light "$upload_mb" 0 "$iface")
    read -r vps_up used_mib min_run max_run <<< "$res"
  fi

  if [[ -z "$vps_up" ]] || ! awk -v u="$vps_up" 'BEGIN{exit !(u > 0.5)}'; then
    err "Failed to measure VPS upload speed (got '${vps_up}'). Check outbound connectivity."
    exit 1
  fi

  local eff_port="$vps_up"
  if [[ -n "$local_down" ]] && [[ "$local_down" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    eff_port=$(awk -v a="$vps_up" -v b="$local_down" 'BEGIN { printf "%.1f", (a < b ? a : b) }')
  fi

  echo ""
  echo -e "${BOLD}--- Measurement & Recommendation ---${NC}"
  echo -e "  Measured VPS Upload Port : ${BOLD}${vps_up} Mbps${NC} (test traffic used: ${used_mib} MiB)"
  if [[ -n "$local_down" ]]; then
    echo -e "  Effective Bottleneck Cap : ${BOLD}${eff_port} Mbps${NC} (min(VPS up, Local down))"
  fi
  echo -e "  Wire Overhead Formula    : WireRate = bandwidth_mbps * ${fec_factor} * 1.08 / (1 - loss)"

  # Warn if burst vs steady-state diverged significantly in either direction (max/min >= 2.0x).
  local large_gap="0"
  if [[ "$detailed" == "0" && "$method" != "speedtest" && -n "$min_run" && -n "$max_run" ]]; then
    local gap_ratio
    gap_ratio=$(awk -v lo="$min_run" -v hi="$max_run" 'BEGIN {
      if (lo > 0.5 && hi > 0.5) {
        printf "%.1f", hi / lo
      } else {
        printf "1.0"
      }
    }')
    if awk -v r="$gap_ratio" 'BEGIN { exit !(r >= 2.0) }'; then
      large_gap="1"
      echo ""
      warn "Large variance detected across stages (min ${min_run} Mbps vs max ${max_run} Mbps, steady ${vps_up} Mbps) [${gap_ratio}x]!"
      echo "  This usually means either a cloud NIC burst bucket or upstream CDN single-IP throttling."
      echo "  For higher accuracy, run a detailed check:"
      echo "    1) VPS detailed test (Ookla speedtest or ~90 MiB sustained curl; skip on strict metered plans):"
      echo "       ./scripts/bench-bandwidth.sh server --detailed --fec ${ds}/${ps}"
      echo "    2) Or run client-side inflection sweep directly over your real cross-border route:"
      echo "       sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080"
    fi
  fi
  echo ""

  local deploy_iface_arg=""
  if [[ -n "$iface" ]]; then
    deploy_iface_arg=" --outbound-interface ${iface}"
  fi

  local tier final_bw final_stripe="auto" final_wnd="4096" final_max_loss="0.50" final_burst_kb="48"
  tier=$(awk -v u="$eff_port" 'BEGIN { if (u <= 50) print "tiny"; else if (u <= 350) print "medium"; else print "large" }')

  if [[ "$tier" == "tiny" ]]; then
    # Small-bandwidth VPS (e.g. 10M-50M, such as 20M lossy VPS)
    local safe_bw nofec_bw
    safe_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.90 }')")
    nofec_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.90 }')")
    final_bw="$safe_bw"
    final_stripe="auto"
    final_wnd="1024"
    final_max_loss="0.30"
    final_burst_kb="16"
    ok "Detected small-bandwidth VPS (<= 50 Mbps). Using tight anti-policer wire-rate tuning:"
    echo -e "  ${GREEN}Recommended (wire-rate budget ~90% of port; auto_fec + auto stripe_conns adapt to loss):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${safe_bw}${NC} | stripe_conns: ${BOLD}auto${NC} | brutal_max_loss: ${BOLD}0.30${NC} | brutal_burst_kb: ${BOLD}16${NC}"
    echo -e "  ${CYAN}Metered-traffic / ultra-tight port tip (FEC 0/0 disables parity overhead):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${nofec_bw}${NC} | stripe_conns: ${BOLD}auto${NC} | FEC: 0/0 (or 10/2 for mild loss)"
    echo ""
    echo "  Suggested deploy command:"
    echo "    sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec ${ds}/${ps} --bandwidth ${safe_bw}${deploy_iface_arg}"
    echo "  Suggested server.yaml kcp block for small/lossy VPS:"
    echo "    kcp: { mode: brutal, mtu: 1350, sndwnd: 1024, rcvwnd: 1024, data_shards: ${ds}, parity_shards: ${ps}, bandwidth_mbps: ${safe_bw}, brutal_max_loss: 0.30, brutal_burst_kb: 16 }"
    echo "  Optional client sweep (~12-16 MiB total, auto early-stop):"
    echo "    sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --preset small"
  elif [[ "$tier" == "medium" ]]; then
    local safe_bw clean_bw
    safe_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.90 }')")
    clean_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.95 }')")
    final_bw="$safe_bw"
    final_stripe="auto"
    ok "Detected medium / hard-capped port VPS (50-350 Mbps)."
    echo -e "  ${GREEN}Recommended (wire-rate budget ~90% of port; auto_fec + auto stripe_conns adapt to loss):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${safe_bw}${NC}   |   stripe_conns: ${BOLD}auto${NC}   |   FEC: ${ds}/${ps}"
    echo -e "  ${CYAN}Alternative (clean low-loss line, e.g. <5% loss):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${clean_bw}${NC}   |   stripe_conns: ${BOLD}auto${NC}   |   FEC: ${ds}/${ps}"
    echo ""
    echo "  Suggested deploy command:"
    echo "    sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec ${ds}/${ps} --bandwidth ${safe_bw}${deploy_iface_arg}"
  else
    # Large-port VPS (> 350 Mbps): set recommended server wire-rate ceiling to ~90% of
    # measured steady-state port capacity.
    local rec_bw cons_bw
    rec_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.90 }')")
    cons_bw=$(round_bw "$(awk -v p="$eff_port" 'BEGIN { printf "%.1f", p * 0.80 }')")
    final_bw="$rec_bw"
    final_stripe="auto"

    local s1 s2 s3 s4
    s1=$(round_bw "$(awk -v b="$rec_bw" 'BEGIN { printf "%.1f", b * 0.40 }')")
    s2=$(round_bw "$(awk -v b="$rec_bw" 'BEGIN { printf "%.1f", b * 0.60 }')")
    s3="$cons_bw"
    s4="$rec_bw"

    ok "Detected large-port VPS (steady-state ${vps_up} Mbps). Derived from steady-state port:"
    echo -e "  ${GREEN}Recommended (wire-rate budget ~90% of steady-state ${eff_port} Mbps):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${rec_bw}${NC}   |   stripe_conns: ${BOLD}auto${NC}   |   FEC: ${ds}/${ps}"
    echo -e "  ${CYAN}Conservative alternative (~80% wire-rate baseline):${NC}"
    echo -e "    bandwidth_mbps: ${BOLD}${cons_bw}${NC}   |   stripe_conns: ${BOLD}auto${NC}   |   FEC: ${ds}/${ps}"
    echo ""
    echo "  Suggested deploy command:"
    echo "    sudo ./scripts/deploy.sh server --port 40443 --sni www.microsoft.com --fec ${ds}/${ps} --bandwidth ${rec_bw}${deploy_iface_arg}"
    echo "  Optional client inflection sweep (~16-24 MiB total, auto early-stop; no server edit needed):"
    echo "    sudo ./scripts/bench-bandwidth.sh sweep --proxy socks5h://127.0.0.1:1080 --rates \"${s1},${s2},${s3},${s4}\" --size-mb 6"
  fi

  if [[ -n "$out_env" ]]; then
    cat > "$out_env" <<ENVEOF
BENCH_STEADY_MBPS=${vps_up}
BENCH_TIER=${tier}
BENCH_REC_BW=${final_bw}
BENCH_REC_STRIPE=${final_stripe}
BENCH_REC_WND=${final_wnd}
BENCH_REC_MAX_LOSS=${final_max_loss}
BENCH_REC_BURST_KB=${final_burst_kb}
BENCH_LARGE_GAP=${large_gap}
ENVEOF
  fi
}

# ==============================================================================
# Mode 2: probe (Read-only low-traffic single-thread HTTPS check + ping)
# ==============================================================================
run_single_download() {
  local proxy="$1"
  local url="$2"
  local max_time="$3"
  local raw sz tt ts code
  raw=$(curl -x "$proxy" -s -o /dev/null --connect-timeout 6 --max-time "$max_time" \
    -w '%{size_download} %{time_total} %{time_starttransfer} %{http_code}' "$url" 2>/dev/null || echo "0 0 0 000")
  read -r sz tt ts code <<< "$raw"
  # Compute pure body-transfer bytes/sec (excluding handshake/TTFB so 4 MiB downloads stay
  # accurate even on 180ms RTT links).
  awk -v s="${sz:-0}" -v t="${tt:-0}" -v f="${ts:-0}" -v c="${code:-000}" 'BEGIN {
    tx = t - f
    if (tx < 0.03) tx = (t > 0.03 ? t : 0.03)
    bps = (s > 0 ? s / tx : 0)
    printf "%.1f %s %.2f %s", bps, s, tx, c
  }'
}

cmd_probe() {
  local proxy=""
  local server_ip=""
  local size_mb="4"
  local runs="1"
  local max_time="10"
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

  echo -e "${BOLD}=== kcp-over-tcp Low-Traffic Single-Thread Probe ===${NC}"
  info "Proxy: ${proxy} | Runs: ${runs} x ${size_mb} MiB (max ${max_time}s/run)"

  if [[ -n "$server_ip" ]] && command -v ping >/dev/null 2>&1; then
    info "Measuring ICMP RTT & loss to ${server_ip} (10 packets)..."
    local pout loss rtt
    pout=$(ping -c 10 -i 0.2 -W 2 "$server_ip" 2>&1 || true)
    loss=$(echo "$pout" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p')
    rtt=$(echo "$pout" | awk -F'/' '/rtt|round-trip/ {print $5}')
    echo -e "  ICMP RTT: ${BOLD}${rtt:-?} ms${NC} | ICMP Loss: ${BOLD}${loss:-?}%${NC}"
  fi

  local sum="0" peak="0" ok_runs="0" total_bytes="0"
  for (( i=1; i<=runs; i++ )); do
    local res spd sz tm code mbs mbps
    res=$(run_single_download "$proxy" "$url" "$max_time")
    read -r spd sz tm code <<< "$res"
    total_bytes=$(awk -v a="$total_bytes" -v b="${sz:-0}" 'BEGIN { printf "%.0f", a + b }')
    if awk -v s="${sz:-0}" 'BEGIN{exit !(s > 65536)}'; then
      mbs=$(awk -v b="$spd" 'BEGIN { printf "%.2f", b / 1048576 }')
      mbps=$(awk -v b="$spd" 'BEGIN { printf "%.1f", (b * 8) / 1000000 }')
      echo -e "  Run #${i}: ${BOLD}${mbs} MB/s${NC} (${mbps} Mbps) | $(awk -v s="$sz" 'BEGIN{printf "%.2f", s/1048576}') MiB in ${tm}s (HTTP ${code})"
      sum=$(awk -v a="$sum" -v b="$mbs" 'BEGIN { printf "%.4f", a + b }')
      peak=$(awk -v a="$peak" -v b="$mbs" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
      ok_runs=$(( ok_runs + 1 ))
    else
      warn "  Run #${i}: FAILED (downloaded=${sz:-0}B, HTTP=${code:-000}, time=${tm:-0}s)"
    fi
    (( i < runs )) && sleep 0.4
  done

  local used_mib
  used_mib=$(awk -v b="$total_bytes" 'BEGIN { printf "%.2f", b / 1048576 }')
  if (( ok_runs > 0 )); then
    local avg avg_mbps peak_mbps
    avg=$(awk -v s="$sum" -v n="$ok_runs" 'BEGIN { printf "%.2f", s / n }')
    avg_mbps=$(awk -v m="$avg" 'BEGIN { printf "%.1f", m * 8.388608 }')
    peak_mbps=$(awk -v m="$peak" 'BEGIN { printf "%.1f", m * 8.388608 }')
    echo ""
    ok "Single-Thread Summary: avg=${avg} MB/s (${avg_mbps} Mbps) | peak=${peak} MB/s (${peak_mbps} Mbps) | traffic=${used_mib} MiB"
  else
    err "All probe runs failed (traffic=${used_mib} MiB). Check --proxy address and tunnel connectivity."
    exit 1
  fi
}

# ==============================================================================
# Mode 3: sweep (Low-traffic inflection-point detector with auto early-stop)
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
  local preset=""
  local rates_csv=""
  local size_mb="4"
  local runs="1"
  local max_time="10"
  local service="kcp-over-tcp-client"
  local wait_sec="2.0"
  local early_stop="1"
  local apply_win="0"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --proxy)         proxy="$2"; shift 2 ;;
      --config)        cfg="$2"; shift 2 ;;
      --endpoint)      endpoint="$2"; shift 2 ;;
      --preset)        preset="$2"; shift 2 ;;
      --rates)         rates_csv="$2"; shift 2 ;;
      --size-mb)       size_mb="$2"; shift 2 ;;
      --runs)          runs="$2"; shift 2 ;;
      --max-time)      max_time="$2"; shift 2 ;;
      --service)       service="$2"; shift 2 ;;
      --wait)          wait_sec="$2"; shift 2 ;;
      --no-early-stop) early_stop="0"; shift ;;
      --apply)         apply_win="1"; shift ;;
      -h|--help)       usage; exit 0 ;;
      *)               err "Unknown option for sweep mode: $1"; exit 1 ;;
    esac
  done

  if [[ -z "$rates_csv" ]]; then
    case "$preset" in
      small)  rates_csv="10,14,18,24" ;;
      medium) rates_csv="60,110,160,220" ;;
      large)  rates_csv="200,350,500,700" ;;
      "")     rates_csv="15,30,60,120,250" ;;
      *)      err "Unknown --preset '$preset' (expected: small | medium | large)"; exit 1 ;;
    esac
  fi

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

  echo -e "${BOLD}=== kcp-over-tcp Low-Traffic Inflection Sweep (Single-Thread) ===${NC}"
  info "Config: ${cfg} | Endpoint: ${endpoint:-default} | Proxy: ${proxy}"
  info "Ladder: ${rates_csv} Mbps | ${runs}x ${size_mb} MiB/step (max ${max_time}s) | Early-stop: $( (( early_stop )) && echo ON || echo OFF )"
  warn "Reminder: v1.2+ negotiates min(server, client). Ensure server bandwidth_mbps >= max tested rate!"
  echo ""

  printf "%-12s | %-16s | %-12s | %-20s\n" "Target Mbps" "Runs (MB/s)" "Avg (MB/s)" "Peak (MB/s / Mbps)"
  printf "%s\n" "----------------------------------------------------------------------"

  IFS=',' read -ra RATES <<< "$rates_csv"
  local -a REC_RATES=()
  local -a REC_AVGS=()
  local best_avg="0"
  local total_bytes="0"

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
      total_bytes=$(awk -v a="$total_bytes" -v b="${sz:-0}" 'BEGIN { printf "%.0f", a + b }')
      if awk -v s="${sz:-0}" 'BEGIN{exit !(s > 65536)}'; then
        mbs=$(awk -v b="$spd" 'BEGIN { printf "%.2f", b / 1048576 }')
        sum=$(awk -v a="$sum" -v b="$mbs" 'BEGIN { printf "%.4f", a + b }')
        peak=$(awk -v a="$peak" -v b="$mbs" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
        ok_n=$(( ok_n + 1 ))
      else
        mbs="ERR"
      fi
      run_str="${run_str}${run_str:+, }${mbs}"
      (( r < runs )) && sleep 0.3
    done

    local avg="0.00" peak_mbps="0.0"
    if (( ok_n > 0 )); then
      avg=$(awk -v s="$sum" -v n="$ok_n" 'BEGIN { printf "%.2f", s / n }')
      peak_mbps=$(awk -v m="$peak" 'BEGIN { printf "%.1f", m * 8.388608 }')
    fi
    printf "%-12s | %-16s | %-12s | %6.2f MB/s (%5s Mbps)\n" "${rate} Mbps" "$run_str" "${avg} MB/s" "$peak" "$peak_mbps"

    REC_RATES+=("$rate")
    REC_AVGS+=("$avg")

    # Early-stop if we already have a baseline and this higher rate gained <5% (plateau or drop)
    if (( early_stop == 1 && ${#REC_RATES[@]} >= 2 )); then
      if awk -v cur="$avg" -v best="$best_avg" 'BEGIN { exit !(best > 0.2 && cur <= best * 1.05) }'; then
        info "Early-stop triggered at ${rate} Mbps (no meaningful gain over best ${best_avg} MB/s; saving metered traffic)."
        if awk -v cur="$avg" -v best="$best_avg" 'BEGIN { exit !(cur > best) }'; then
          best_avg="$avg"
        fi
        break
      fi
    fi

    best_avg=$(awk -v a="$best_avg" -v b="$avg" 'BEGIN { printf "%.2f", (b > a ? b : a) }')
  done

  # Pick the lowest rate achieving >= 95% of peak average speed (true inflection point).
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

  local used_mib
  used_mib=$(awk -v b="$total_bytes" 'BEGIN { printf "%.2f", b / 1048576 }')
  echo ""
  if [[ -n "$winner_rate" ]]; then
    ok "Optimal Inflection Point: bandwidth_mbps = ${BOLD}${winner_rate}${NC} (avg ${winner_avg} MB/s) | total payload=${used_mib} MiB"
    echo "  Apply 'bandwidth_mbps: ${winner_rate}' on BOTH your VPS (/etc/kcp-over-tcp/server.yaml) and client."
    if [[ "$apply_win" == "1" ]]; then
      patch_yaml_bw "$cfg" "$endpoint" "$winner_rate"
      systemctl restart "$service"
      keep_winner="1"
      ok "Applied bandwidth_mbps=${winner_rate} to ${cfg} and restarted ${service}."
    fi
  else
    err "No valid speed measurements collected (payload=${used_mib} MiB); original config will be restored."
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
