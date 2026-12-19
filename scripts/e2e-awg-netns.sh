#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
HELPER="${SCRIPT_DIR}/e2e_awg_helper.py"

TMPDIR_E2E="$(mktemp -d /tmp/awg-e2e.XXXXXX)"

if [ -z "${BIN:-}" ]; then
  if [ -x "${REPO_ROOT}/u-sing-box" ]; then
    BIN="${REPO_ROOT}/u-sing-box"
  elif [ -x "${REPO_ROOT}/sing-box-awg" ]; then
    echo "WARNING: ${REPO_ROOT}/u-sing-box not found; falling back to deprecated ${REPO_ROOT}/sing-box-awg" >&2
    BIN="${REPO_ROOT}/sing-box-awg"
  else
    rm -rf "$TMPDIR_E2E"
    echo "ERROR: BIN is not set and neither ${REPO_ROOT}/u-sing-box nor ${REPO_ROOT}/sing-box-awg was found; build it first or pass BIN=/path/to/binary" >&2
    exit 1
  fi
fi
RACE_BIN="${RACE_BIN:-${TMPDIR_E2E}/u-sing-box-race}"
RACE_BUILD_TAGS="${RACE_BUILD_TAGS:-with_gvisor,with_wireguard,with_awg}"
SKIP_RACE_BUILD="${SKIP_RACE_BUILD:-0}"

declare -a BG_PIDS=()
declare -a NETNS_LIST=()

log() {
  printf '[E2E %s] %s\n' "$(date +%H:%M:%S)" "$*"
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

cleanup() {
  set +e
  for pid in "${BG_PIDS[@]:-}"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  BG_PIDS=()

  for ns in "${NETNS_LIST[@]:-}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  NETNS_LIST=()

  if [ "${KEEP_LOGS:-0}" != "1" ]; then
    rm -rf "$TMPDIR_E2E"
  else
    log "Logs preserved at $TMPDIR_E2E"
  fi
}
trap cleanup EXIT

track_pid() {
  BG_PIDS+=("$1")
}

stop_tracked_pids() {
  for pid in "${BG_PIDS[@]:-}"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      for _ in $(seq 1 50); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  BG_PIDS=()
}

reset_netns() {
  stop_tracked_pids
  for ns in "${NETNS_LIST[@]:-}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  NETNS_LIST=()
}

create_ns() {
  local ns="$1"
  ip netns del "$ns" 2>/dev/null || true
  ip netns add "$ns"
  ip netns exec "$ns" ip link set lo up
  NETNS_LIST+=("$ns")
}

link_veth_mtu1500() {
  local ns1="$1" if1="$2" cidr1="$3"
  local ns2="$4" if2="$5" cidr2="$6"
  ip link add "$if1" type veth peer name "$if2"
  ip link set "$if1" netns "$ns1"
  ip link set "$if2" netns "$ns2"
  ip netns exec "$ns1" ip link set "$if1" mtu 1500 up
  ip netns exec "$ns2" ip link set "$if2" mtu 1500 up
  ip netns exec "$ns1" ip addr add "$cidr1" dev "$if1"
  ip netns exec "$ns2" ip addr add "$cidr2" dev "$if2"
}

add_dummy_target() {
  local ns="$1" cidr="$2"
  ip netns exec "$ns" ip addr add "$cidr" dev lo
}

set_default_route() {
  local ns="$1" dev="$2" via="$3"
  ip netns exec "$ns" ip route replace default via "$via" dev "$dev"
}

gen_kp() {
  local out
  out="$("$BIN" generate wg-keypair)"
  local priv pub
  priv="$(echo "$out" | awk -F': ' '/PrivateKey:/{print $2}')"
  pub="$(echo "$out" | awk -F': ' '/PublicKey:/{print $2}')"
  printf '%s %s\n' "$priv" "$pub"
}

gen_hpk() {
  python3 "$HELPER" gen-hpk
}

wait_tcp_port() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 80); do
    if ip netns exec "$ns" python3 -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); s.connect(('$ip', $port)); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

wait_socks_and_transfer() {
  local ns="$1" socks="$2" dst_ip="$3" tcp_port="$4" udp_port="$5" tcp_bytes="$6" udp_count="$7" udp_size="$8"
  wait_tcp_port "$ns" "${socks%:*}" "${socks#*:}" || die "SOCKS port $socks never opened in $ns"
  ip netns exec "$ns" python3 "$HELPER" tcp-check --socks "$socks" --dst-ip "$dst_ip" --dst-port "$tcp_port" --bytes "$tcp_bytes" --timeout 30
  ip netns exec "$ns" python3 "$HELPER" udp-check --socks "$socks" --dst-ip "$dst_ip" --dst-port "$udp_port" --count "$udp_count" --size "$udp_size" --timeout 20
}

run_pair_scenario() {
  local label="$1"
  local bin_path="$2"
  local ep_type="$3"
  local srv_system="$4"
  local awg_json="$5"
  local pka_json="$6"
  local capture_pcap="${7:-}"
  local peer_extra_json="${8:-}"

  log "--- Running pair scenario: $label (type=$ep_type system=$srv_system) ---"
  reset_netns
  create_ns ns_srv
  create_ns ns_cli
  link_veth_mtu1500 ns_srv veth-srv 10.200.1.1/24 ns_cli veth-cli 10.200.1.2/24
  add_dummy_target ns_srv 198.51.100.10/32
  set_default_route ns_srv veth-srv 10.200.1.254
  set_default_route ns_cli veth-cli 10.200.1.1

  read -r SRV_PRIV SRV_PUB <<< "$(gen_kp)"
  read -r CLI_PRIV CLI_PUB <<< "$(gen_kp)"

  ip netns exec ns_srv python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_E2E/${label}_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_srv 127.0.0.1 9000 || die "echo server failed in ns_srv"

  local tcpdump_pid=""
  if [ -n "$capture_pcap" ]; then
    ip netns exec ns_srv tcpdump -i veth-srv -n -U -w "$capture_pcap" udp port 51820 >"$TMPDIR_E2E/${label}_tcpdump.log" 2>&1 &
    tcpdump_pid=$!
    track_pid "$tcpdump_pid"
    sleep 0.3
  fi

  local srv_cfg="$TMPDIR_E2E/${label}_srv.json"
  local cli_cfg="$TMPDIR_E2E/${label}_cli.json"

  cat > "$srv_cfg" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "$ep_type",
      "tag": "ep-srv",
      "system": $srv_system,
      "listen_port": 51820,
      "address": ["10.201.0.1/24"],
      "private_key": "$SRV_PRIV",
      ${awg_json}
      "peers": [
        {
          "public_key": "$CLI_PUB",
          ${peer_extra_json}
          "allowed_ips": ["10.201.0.2/32"]
        }
      ]
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "rules": [
      { "inbound": ["ep-srv"], "outbound": "direct" }
    ]
  }
}
EOF

  cat > "$cli_cfg" <<EOF
{
  "log": { "level": "info" },
  "dns": {
    "servers": [
      { "type": "hosts", "tag": "dns-hosts", "predefined": { "echo.awg.test": "198.51.100.10" } }
    ]
  },
  "inbounds": [
    { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "$ep_type",
      "tag": "ep-cli",
      "domain_resolver": "dns-hosts",
      "address": ["10.201.0.2/32"],
      "private_key": "$CLI_PRIV",
      ${awg_json}
      "peers": [
        {
          "address": "10.200.1.1",
          "port": 51820,
          "public_key": "$SRV_PUB",
          ${pka_json}
          ${peer_extra_json}
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": {
    "rules": [
      { "inbound": ["socks-in"], "outbound": "ep-cli" }
    ]
  }
}
EOF

  ip netns exec ns_srv "$bin_path" run -c "$srv_cfg" >"$TMPDIR_E2E/${label}_srv.log" 2>&1 &
  track_pid $!
  sleep 0.4
  ip netns exec ns_cli "$bin_path" run -c "$cli_cfg" >"$TMPDIR_E2E/${label}_cli.log" 2>&1 &
  track_pid $!

  wait_socks_and_transfer ns_cli "127.0.0.1:1080" "198.51.100.10" 9000 9001 262144 32 900
  if [ "$ep_type" = "awg" ]; then
    ip netns exec ns_cli python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-host "echo.awg.test" --dst-port 9000 --bytes 65536 --timeout 20
  fi

  if [ -n "$tcpdump_pid" ]; then
    sleep 0.2
    kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true
  fi
}

# ==============================================================================
# GROUP 1: Full AWG 3.1 + tcpdump wire proof + AWG 2.0/1.0 + S_i != S4 + trailers
# ==============================================================================
group1_awg31_wire_and_profiles() {
  log "=== GROUP 1: AWG 3.1 wire obfuscation (tcpdump), AWG 2.0, AWG 1.0, Disparate S_i ==="
  local hpk
  hpk="$(gen_hpk)"

  local awg31_fields
  awg31_fields="$(cat <<EOF
      "jc": 4,
      "jmin": 32,
      "jmax": 120,
      "s1": 16,
      "s2": 16,
      "s3": 16,
      "s4": 16,
      "h1": "10000-20000",
      "h2": "20001-30000",
      "h3": "30001-40000",
      "h4": "40001-50000",
      "i1": "<b 0x474554202f2048545450><t><r 8>",
      "i2": "<rc 12>",
      "i3": "<rd 10>",
      "i4": "<r 16>",
      "i5": "<b 0xfeedface>",
      "header_protection_key": "$hpk",
      "content_padding_addition": "16-48",
      "random_trailers": true,
      "disable_cookies": true,
      "rekey_after_time": 60,
      "rekey_timeout": 2,
      "reject_after_time": 120,
      "keepalive_timeout": 5,
      "max_handshake_attempts": 10,
EOF
)"
  local pcap1="$TMPDIR_E2E/g1_awg31.pcap"
  run_pair_scenario "g1_awg31" "$BIN" "awg" false "$awg31_fields" '"persistent_keepalive_interval": "15-25",' "$pcap1"
  python3 "$HELPER" verify-pcap --pcap "$pcap1" --port 51820 --i1-hex "474554202f2048545450" --i5-hex "feedface" --jc 4 --jmin 32 --jmax 120 --min-init-len 164 \
    --hpk "$hpk" --s1 16 --s2 16 --s3 16 --s4 16 --h1 10000-20000 --h2 20001-30000 --h3 30001-40000 --h4 40001-50000 --expect-trailers

  # AWG 2.0
  local awg20_fields
  awg20_fields="$(cat <<EOF
      "jc": 3,
      "jmin": 40,
      "jmax": 90,
      "s1": 15,
      "s2": 18,
      "s3": 20,
      "s4": 24,
      "h1": "1000-2000",
      "h2": "2001-3000",
      "h3": "3001-4000",
      "h4": "4001-5000",
      "i1": "<b 0xdeadbeef><r 8>",
      "i2": "<rc 6>",
EOF
)"
  run_pair_scenario "g1_awg20" "$BIN" "awg" false "$awg20_fields" ""

  # AWG 1.0
  local awg10_fields
  awg10_fields="$(cat <<EOF
      "jc": 2,
      "jmin": 30,
      "jmax": 60,
      "s1": 15,
      "s2": 20,
      "h1": 1111,
      "h2": 2222,
      "h3": 3333,
      "h4": 4444,
EOF
)"
  run_pair_scenario "g1_awg10" "$BIN" "awg" false "$awg10_fields" ""

  # Disparate S_i + RandomTrailers + wide H1..H4 + HPK
  local hpk_disp
  hpk_disp="$(gen_hpk)"
  local disp_fields
  disp_fields="$(cat <<EOF
      "s1": 17,
      "s2": 23,
      "s3": 12,
      "s4": 31,
      "h1": "1000-1500000000",
      "h2": "1500000001-2500000000",
      "h3": "2500000001-3500000000",
      "h4": "3500000001-4294967294",
      "header_protection_key": "$hpk_disp",
      "random_trailers": true,
EOF
)"
  run_pair_scenario "g1_disparate" "$BIN" "awg" false "$disp_fields" ""

  # WARP-compatible reserved + Jc/Jmin/Jmax + I1
  local warp_fields
  warp_fields="$(cat <<EOF
      "jc": 3,
      "jmin": 20,
      "jmax": 50,
      "i1": "<b 0xdeadbeef>",
EOF
)"
  run_pair_scenario "g1_warp_reserved" "$BIN" "awg" false "$warp_fields" "" "" '"reserved": [1, 2, 3],'
}

# ==============================================================================
# GROUP 2: Original WireGuard regression inside same binary
# ==============================================================================
group2_original_wg_regression() {
  log "=== GROUP 2: Original wireguard endpoint regression ==="
  run_pair_scenario "g2_wireguard" "$BIN" "wireguard" false "" '"persistent_keepalive_interval": 15,'
}

# ==============================================================================
# GROUP 3: Multi-peer NAT/roaming server + route.rules + isolation + both stacks
# ==============================================================================
group3_multipeer_server_roaming_both_stacks() {
  for srv_sys in false true; do
    log "=== GROUP 3: Multi-peer server (system=$srv_sys) + NAT roaming + peer isolation + route.rules ==="
    reset_netns
    create_ns ns_srv
    create_ns ns_cli1
    create_ns ns_cli2
    link_veth_mtu1500 ns_srv veth-s1 10.200.1.1/24 ns_cli1 veth-c1 10.200.1.2/24
    link_veth_mtu1500 ns_srv veth-s2 10.200.2.1/24 ns_cli2 veth-c2 10.200.2.2/24
    add_dummy_target ns_srv 198.51.100.10/32
    set_default_route ns_srv veth-s1 10.200.1.254
    set_default_route ns_cli1 veth-c1 10.200.1.1
    set_default_route ns_cli2 veth-c2 10.200.2.1

    read -r SRV_PRIV SRV_PUB <<< "$(gen_kp)"
    read -r C1_PRIV C1_PUB <<< "$(gen_kp)"
    read -r C2_PRIV C2_PUB <<< "$(gen_kp)"
    local hpk
    hpk="$(gen_hpk)"

    ip netns exec ns_srv python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_E2E/g3_${srv_sys}_echo.log" 2>&1 &
    track_pid $!
    wait_tcp_port ns_srv 127.0.0.1 9000 || die "echo server failed in ns_srv"

    cat > "$TMPDIR_E2E/g3_srv.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-srv",
      "system": $srv_sys,
      "listen_port": 51820,
      "address": ["10.201.0.1/24"],
      "private_key": "$SRV_PRIV",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1000-1999", "h2": "2000-2999", "h3": "3000-3999", "h4": "4000-4999",
      "header_protection_key": "$hpk",
      "random_trailers": true,
      "peers": [
        { "public_key": "$C1_PUB", "allowed_ips": ["10.201.0.2/32"] },
        { "public_key": "$C2_PUB", "allowed_ips": ["10.201.0.3/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": {
    "rules": [
      { "inbound": ["awg-srv"], "outbound": "direct" }
    ]
  }
}
EOF

    write_cli_cfg() {
      local out="$1" priv="$2" tun_ip="$3" dst_srv="$4"
      cat > "$out" <<EOF
{
  "log": { "level": "info" },
  "inbounds": [{ "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }],
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-cli",
      "address": ["$tun_ip"],
      "private_key": "$priv",
      "jc": 3, "jmin": 20, "jmax": 60,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1000-1999", "h2": "2000-2999", "h3": "3000-3999", "h4": "4000-4999",
      "header_protection_key": "$hpk",
      "random_trailers": true,
      "peers": [
        {
          "address": "$dst_srv",
          "port": 51820,
          "public_key": "$SRV_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["socks-in"], "outbound": "awg-cli" }] }
}
EOF
    }
    write_cli_cfg "$TMPDIR_E2E/g3_cli1.json" "$C1_PRIV" "10.201.0.2/32" "10.200.1.1"
    write_cli_cfg "$TMPDIR_E2E/g3_cli2.json" "$C2_PRIV" "10.201.0.3/32" "10.200.2.1"

    ip netns exec ns_srv "$BIN" run -c "$TMPDIR_E2E/g3_srv.json" >"$TMPDIR_E2E/g3_${srv_sys}_srv.log" 2>&1 &
    track_pid $!
    sleep 0.6

    if [ "$srv_sys" = "true" ]; then
      ip netns exec ns_srv ip link show | grep -q "awg" || die "expected Linux awg* kernel TUN interface in system=true mode"
      log "Verified kernel awg TUN interface exists in ns_srv (system=true)"
    fi

    ip netns exec ns_cli1 "$BIN" run -c "$TMPDIR_E2E/g3_cli1.json" >"$TMPDIR_E2E/g3_${srv_sys}_cli1.log" 2>&1 &
    track_pid $!
    ip netns exec ns_cli2 "$BIN" run -c "$TMPDIR_E2E/g3_cli2.json" >"$TMPDIR_E2E/g3_${srv_sys}_cli2.log" 2>&1 &
    track_pid $!

    # Concurrent multi-peer TCP & UDP transfers (testing route->direct via dummy0 target 198.51.100.10 and veth targets, plus kernel TUN 10.201.0.1 when system=true)
    wait_socks_and_transfer ns_cli1 "127.0.0.1:1080" "198.51.100.10" 9000 9001 262144 20 800
    wait_socks_and_transfer ns_cli2 "127.0.0.1:1080" "198.51.100.10" 9000 9001 262144 20 800
    ip netns exec ns_cli1 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 10.200.1.1 --dst-port 9000 --bytes 131072 --timeout 20
    ip netns exec ns_cli2 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 10.200.2.1 --dst-port 9000 --bytes 131072 --timeout 20
    if [ "$srv_sys" = "true" ]; then
      ip netns exec ns_cli1 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 10.201.0.1 --dst-port 9000 --bytes 131072 --timeout 20
      ip netns exec ns_cli2 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 10.201.0.1 --dst-port 9000 --bytes 131072 --timeout 20
    fi

    # Roaming test on client 1: change client source IP from 10.200.1.2 -> 10.200.1.99
    log "Testing client roaming (10.200.1.2 -> 10.200.1.99) with server system=$srv_sys"
    ip netns exec ns_cli1 ip addr flush dev veth-c1
    ip netns exec ns_cli1 ip addr add 10.200.1.99/24 dev veth-c1
    set_default_route ns_cli1 veth-c1 10.200.1.1
    sleep 0.5
    ip netns exec ns_cli1 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 131072 --timeout 20
    ip netns exec ns_cli1 python3 "$HELPER" udp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9001 --count 10 --size 700 --timeout 15

    # Peer source-IP isolation negative check: create rogue client with C1 keys claiming C2 tunnel IP 10.201.0.3
    create_ns ns_rogue
    link_veth_mtu1500 ns_srv veth-sr 10.200.3.1/24 ns_rogue veth-r 10.200.3.2/24
    set_default_route ns_rogue veth-r 10.200.3.1
    write_cli_cfg "$TMPDIR_E2E/g3_rogue.json" "$C1_PRIV" "10.201.0.3/32" "10.200.3.1"
    ip netns exec ns_rogue "$BIN" run -c "$TMPDIR_E2E/g3_rogue.json" >"$TMPDIR_E2E/g3_${srv_sys}_rogue.log" 2>&1 &
    local rogue_pid=$!
    track_pid "$rogue_pid"
    wait_tcp_port ns_rogue 127.0.0.1 1080 || die "rogue socks failed to start"
    if ip netns exec ns_rogue python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 1024 --timeout 3 >/dev/null 2>&1; then
      die "peer isolation failed: C1 keys spoofed C2 tunnel IP 10.201.0.3!"
    fi
    kill -TERM "$rogue_pid" 2>/dev/null || true
    wait "$rogue_pid" 2>/dev/null || true
    ip netns exec ns_cli2 python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 65536 --timeout 20
    log "Peer isolation verified (disallowed source IP dropped and cli2 unaffected)"
  done
}

# ==============================================================================
# GROUP 4: Nested AWG-in-AWG (detour both orderings + VPS cascade + bulk MTU 1500)
# ==============================================================================
group4_nested_awg_and_mtu1500() {
  local hpk_out hpk_in
  hpk_out="$(gen_hpk)"
  hpk_in="$(gen_hpk)"

  # Variant A: detour (test BOTH endpoint JSON orderings + domain peer)
  for order in inner_first outer_first; do
    log "=== GROUP 4A: Nested AWG detour ($order, domain peer, 5MiB TCP + 200x1100B UDP over MTU 1500) ==="
    reset_netns
    create_ns ns_cli
    create_ns ns_hop1
    create_ns ns_hop2
    link_veth_mtu1500 ns_cli veth-c 10.202.1.2/24 ns_hop1 veth-h1a 10.202.1.1/24
    link_veth_mtu1500 ns_hop1 veth-h1b 10.202.2.1/24 ns_hop2 veth-h2 10.202.2.2/24
    add_dummy_target ns_hop2 198.51.100.10/32
    set_default_route ns_cli veth-c 10.202.1.1
    set_default_route ns_hop1 veth-h1b 10.202.2.2
    set_default_route ns_hop2 veth-h2 10.202.2.1

    read -r CLI_OUT_PRIV CLI_OUT_PUB <<< "$(gen_kp)"
    read -r HOP1_PRIV HOP1_PUB <<< "$(gen_kp)"
    read -r CLI_IN_PRIV CLI_IN_PUB <<< "$(gen_kp)"
    read -r HOP2_PRIV HOP2_PUB <<< "$(gen_kp)"

    ip netns exec ns_hop2 python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_E2E/g4a_${order}_echo.log" 2>&1 &
    track_pid $!
    wait_tcp_port ns_hop2 127.0.0.1 9000 || die "hop2 echo server failed"

    cat > "$TMPDIR_E2E/g4a_hop1.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-outer-srv",
      "mtu": 1380,
      "listen_port": 51820,
      "address": ["10.210.0.1/24"],
      "private_key": "$HOP1_PRIV",
      "jc": 2, "jmin": 24, "jmax": 60,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "$hpk_out",
      "random_trailers": true,
      "peers": [
        { "public_key": "$CLI_OUT_PUB", "allowed_ips": ["10.210.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["awg-outer-srv"], "outbound": "direct" }] }
}
EOF

    cat > "$TMPDIR_E2E/g4a_hop2.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-inner-srv",
      "mtu": 1280,
      "listen_port": 51821,
      "address": ["10.220.0.1/24"],
      "private_key": "$HOP2_PRIV",
      "jc": 2, "jmin": 20, "jmax": 50,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "11000-11900", "h2": "12100-12900", "h3": "13100-13900", "h4": "14100-14900",
      "header_protection_key": "$hpk_in",
      "random_trailers": true,
      "peers": [
        { "public_key": "$CLI_IN_PUB", "allowed_ips": ["10.220.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["awg-inner-srv"], "outbound": "direct" }] }
}
EOF

    local ep_outer ep_inner eps_block
    ep_outer="$(cat <<EOF
    {
      "type": "awg",
      "tag": "awg-outer",
      "mtu": 1380,
      "address": ["10.210.0.2/32"],
      "private_key": "$CLI_OUT_PRIV",
      "jc": 2, "jmin": 24, "jmax": 60,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "$hpk_out",
      "random_trailers": true,
      "domain_resolver": "dns-hosts",
      "peers": [
        {
          "address": "hop1.awg.test",
          "port": 51820,
          "public_key": "$HOP1_PUB",
          "allowed_ips": ["10.210.0.0/24", "10.202.2.0/24"]
        }
      ]
    }
EOF
)"
    ep_inner="$(cat <<EOF
    {
      "type": "awg",
      "tag": "awg-inner",
      "mtu": 1280,
      "detour": "awg-outer",
      "domain_resolver": "dns-hosts",
      "address": ["10.220.0.2/32"],
      "private_key": "$CLI_IN_PRIV",
      "jc": 2, "jmin": 20, "jmax": 50,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "11000-11900", "h2": "12100-12900", "h3": "13100-13900", "h4": "14100-14900",
      "header_protection_key": "$hpk_in",
      "random_trailers": true,
      "peers": [
        {
          "address": "10.202.2.2",
          "port": 51821,
          "public_key": "$HOP2_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
EOF
)"
    if [ "$order" = "inner_first" ]; then
      eps_block="$ep_inner,
$ep_outer"
    else
      eps_block="$ep_outer,
$ep_inner"
    fi

    cat > "$TMPDIR_E2E/g4a_cli.json" <<EOF
{
  "log": { "level": "info" },
  "dns": {
    "servers": [
      { "type": "hosts", "tag": "dns-hosts", "predefined": { "hop1.awg.test": "10.202.1.1", "echo.awg.test": "198.51.100.10" } }
    ]
  },
  "inbounds": [{ "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }],
  "endpoints": [
$eps_block
  ],
  "route": { "rules": [{ "inbound": ["socks-in"], "outbound": "awg-inner" }] }
}
EOF

    ip netns exec ns_hop2 "$BIN" run -c "$TMPDIR_E2E/g4a_hop2.json" >"$TMPDIR_E2E/g4a_${order}_hop2.log" 2>&1 &
    track_pid $!
    ip netns exec ns_hop1 "$BIN" run -c "$TMPDIR_E2E/g4a_hop1.json" >"$TMPDIR_E2E/g4a_${order}_hop1.log" 2>&1 &
    track_pid $!
    sleep 0.5
    ip netns exec ns_cli "$BIN" run -c "$TMPDIR_E2E/g4a_cli.json" >"$TMPDIR_E2E/g4a_${order}_cli.log" 2>&1 &
    track_pid $!

    wait_socks_and_transfer ns_cli "127.0.0.1:1080" "198.51.100.10" 9000 9001 5242880 200 1100
    ip netns exec ns_cli python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-host "echo.awg.test" --dst-port 9000 --bytes 262144 --timeout 20
  done

  # Variant B: VPS cascade (awg-in -> route -> awg-out -> exit server) + 5MiB TCP & bulk UDP over MTU 1500
  log "=== GROUP 4B: Nested AWG VPS cascade (awg-in -> route -> awg-out, 5MiB TCP + 200x1100B UDP over MTU 1500) ==="
  reset_netns
  create_ns ns_cli
  create_ns ns_vps
  create_ns ns_exit
  link_veth_mtu1500 ns_cli veth-c 10.202.1.2/24 ns_vps veth-va 10.202.1.1/24
  link_veth_mtu1500 ns_vps veth-vb 10.202.2.1/24 ns_exit veth-e 10.202.2.2/24
  add_dummy_target ns_exit 198.51.100.10/32
  set_default_route ns_cli veth-c 10.202.1.1
  set_default_route ns_vps veth-vb 10.202.2.2
  set_default_route ns_exit veth-e 10.202.2.1

  read -r C_PRIV C_PUB <<< "$(gen_kp)"
  read -r VPS_IN_PRIV VPS_IN_PUB <<< "$(gen_kp)"
  read -r VPS_OUT_PRIV VPS_OUT_PUB <<< "$(gen_kp)"
  read -r EXIT_PRIV EXIT_PUB <<< "$(gen_kp)"

  ip netns exec ns_exit python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_E2E/g4b_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_exit 127.0.0.1 9000 || die "exit echo server failed"

  cat > "$TMPDIR_E2E/g4b_exit.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-exit",
      "mtu": 1280,
      "listen_port": 51821,
      "address": ["10.212.0.1/24"],
      "private_key": "$EXIT_PRIV",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "21000-21900", "h2": "22100-22900", "h3": "23100-23900", "h4": "24100-24900",
      "header_protection_key": "$hpk_in",
      "random_trailers": true,
      "peers": [
        { "public_key": "$VPS_OUT_PUB", "allowed_ips": ["10.212.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["awg-exit"], "outbound": "direct" }] }
}
EOF

  cat > "$TMPDIR_E2E/g4b_vps.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-in",
      "mtu": 1380,
      "listen_port": 51820,
      "address": ["10.211.0.1/24"],
      "private_key": "$VPS_IN_PRIV",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "$hpk_out",
      "random_trailers": true,
      "peers": [
        { "public_key": "$C_PUB", "allowed_ips": ["10.211.0.2/32"] }
      ]
    },
    {
      "type": "awg",
      "tag": "awg-out",
      "mtu": 1280,
      "address": ["10.212.0.2/32"],
      "private_key": "$VPS_OUT_PRIV",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "21000-21900", "h2": "22100-22900", "h3": "23100-23900", "h4": "24100-24900",
      "header_protection_key": "$hpk_in",
      "random_trailers": true,
      "peers": [
        {
          "address": "10.202.2.2",
          "port": 51821,
          "public_key": "$EXIT_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["awg-in"], "outbound": "awg-out" }] }
}
EOF

  cat > "$TMPDIR_E2E/g4b_cli.json" <<EOF
{
  "log": { "level": "info" },
  "inbounds": [{ "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }],
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-cli",
      "mtu": 1380,
      "address": ["10.211.0.2/32"],
      "private_key": "$C_PRIV",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "$hpk_out",
      "random_trailers": true,
      "peers": [
        {
          "address": "10.202.1.1",
          "port": 51820,
          "public_key": "$VPS_IN_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["socks-in"], "outbound": "awg-cli" }] }
}
EOF

  ip netns exec ns_exit "$BIN" run -c "$TMPDIR_E2E/g4b_exit.json" >"$TMPDIR_E2E/g4b_exit.log" 2>&1 &
  track_pid $!
  ip netns exec ns_vps "$BIN" run -c "$TMPDIR_E2E/g4b_vps.json" >"$TMPDIR_E2E/g4b_vps.log" 2>&1 &
  track_pid $!
  sleep 0.5
  ip netns exec ns_cli "$BIN" run -c "$TMPDIR_E2E/g4b_cli.json" >"$TMPDIR_E2E/g4b_cli.log" 2>&1 &
  track_pid $!

  wait_socks_and_transfer ns_cli "127.0.0.1:1080" "198.51.100.10" 9000 9001 5242880 200 1100
}

# ==============================================================================
# GROUP 5: -race binary E2E, graceful SIGINT/SIGTERM, link flap recovery
# ==============================================================================
group5_race_shutdown_and_link_flap() {
  log "=== GROUP 5: -race binary E2E, graceful shutdown, link flap recovery ==="
  if [ "$SKIP_RACE_BUILD" != "1" ] && [ ! -x "$RACE_BIN" ]; then
    log "Building -race binary at $RACE_BIN (tags=$RACE_BUILD_TAGS)"
    (
      cd "$REPO_ROOT"
      PATH="/usr/local/go/bin:$PATH" GOCACHE="$TMPDIR_E2E/gocache" \
        CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -race \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.9-u-sing-box' $(cat release/LDFLAGS)" \
        -tags "$RACE_BUILD_TAGS" \
        -o "$RACE_BIN" ./cmd/sing-box
    )
  fi

  local hpk
  hpk="$(gen_hpk)"
  local race_awg
  race_awg="$(cat <<EOF
      "jc": 3, "jmin": 30, "jmax": 80,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1000-1999", "h2": "2000-2999", "h3": "3000-3999", "h4": "4000-4999",
      "i1": "<b 0xdeadbeef><t>",
      "header_protection_key": "$hpk",
      "content_padding_addition": "8-32",
      "random_trailers": true,
EOF
)"
  run_pair_scenario "g5_race" "$RACE_BIN" "awg" false "$race_awg" '"persistent_keepalive_interval": 10,'

  # Verify clean SIGINT shutdown on client and SIGTERM shutdown on server without hangs or DATA RACE
  local race_pids=("${BG_PIDS[@]}")
  local srv_pid="${race_pids[1]}"
  local cli_pid="${race_pids[2]}"
  local echo_pid="${race_pids[0]}"

  kill -INT "$cli_pid"
  for _ in $(seq 1 50); do
    kill -0 "$cli_pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$cli_pid" 2>/dev/null; then
    die "-race client hung on SIGINT"
  fi
  wait "$cli_pid" || die "-race client exited non-zero on SIGINT"

  kill -TERM "$srv_pid"
  for _ in $(seq 1 50); do
    kill -0 "$srv_pid" 2>/dev/null || break
    sleep 0.1
  done
  if kill -0 "$srv_pid" 2>/dev/null; then
    die "-race server hung on SIGTERM"
  fi
  wait "$srv_pid" || die "-race server exited non-zero on SIGTERM"

  kill -TERM "$echo_pid" 2>/dev/null || true
  wait "$echo_pid" 2>/dev/null || true
  BG_PIDS=()

  if grep -q "WARNING: DATA RACE" "$TMPDIR_E2E/g5_race_cli.log" "$TMPDIR_E2E/g5_race_srv.log"; then
    cat "$TMPDIR_E2E/g5_race_cli.log" "$TMPDIR_E2E/g5_race_srv.log" >&2
    die "DATA RACE detected in -race E2E run!"
  fi
  log "Verified graceful SIGINT/SIGTERM exit cleanly with zero DATA RACE warnings"

  # Link flap & local address change recovery test
  log "Testing link flap recovery (ip link down -> up + IP change)"
  run_pair_scenario "g5_flap" "$BIN" "awg" false "$race_awg" '"persistent_keepalive_interval": 2,'
  ip netns exec ns_cli ip link set veth-cli down
  sleep 1
  ip netns exec ns_cli ip link set veth-cli up
  ip netns exec ns_cli ip addr flush dev veth-cli
  ip netns exec ns_cli ip addr add 10.200.1.3/24 dev veth-cli
  set_default_route ns_cli veth-cli 10.200.1.1
  sleep 2
  wait_socks_and_transfer ns_cli "127.0.0.1:1080" "198.51.100.10" 9000 9001 262144 20 900
  log "Verified tunnel recovered cleanly after link flap and local IP change"
}

# ==============================================================================
# GROUP 6: Clean WG throughput parity (wireguard vs clean awg with zero obf)
# ==============================================================================
group6_plain_wg_throughput_parity() {
  log "=== GROUP 6: Throughput parity (built-in wireguard vs clean awg, 5 interleaved paired rounds) ==="
  reset_netns
  create_ns ns_srv
  create_ns ns_cli
  link_veth_mtu1500 ns_srv veth-srv 10.200.1.1/24 ns_cli veth-cli 10.200.1.2/24
  add_dummy_target ns_srv 198.51.100.10/32
  set_default_route ns_srv veth-srv 10.200.1.254
  set_default_route ns_cli veth-cli 10.200.1.1

  read -r WG_SRV_PRIV WG_SRV_PUB <<< "$(gen_kp)"
  read -r WG_CLI_PRIV WG_CLI_PUB <<< "$(gen_kp)"
  read -r AWG_SRV_PRIV AWG_SRV_PUB <<< "$(gen_kp)"
  read -r AWG_CLI_PRIV AWG_CLI_PUB <<< "$(gen_kp)"

  ip netns exec ns_srv python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_E2E/g6_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_srv 127.0.0.1 9000 || die "echo server failed in g6"

  cat > "$TMPDIR_E2E/g6_wg_srv.json" <<EOF
{
  "log": { "level": "warn" },
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "ep-wg-srv",
      "system": false,
      "mtu": 1408,
      "listen_port": 51820,
      "address": ["10.201.0.1/24"],
      "private_key": "$WG_SRV_PRIV",
      "peers": [
        { "public_key": "$WG_CLI_PUB", "allowed_ips": ["10.201.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["ep-wg-srv"], "outbound": "direct" }] }
}
EOF

  cat > "$TMPDIR_E2E/g6_wg_cli.json" <<EOF
{
  "log": { "level": "warn" },
  "inbounds": [
    { "type": "socks", "tag": "socks-wg", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "ep-wg-cli",
      "system": false,
      "mtu": 1408,
      "address": ["10.201.0.2/32"],
      "private_key": "$WG_CLI_PRIV",
      "peers": [
        {
          "address": "10.200.1.1",
          "port": 51820,
          "public_key": "$WG_SRV_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["socks-wg"], "outbound": "ep-wg-cli" }] }
}
EOF

  cat > "$TMPDIR_E2E/g6_awg_srv.json" <<EOF
{
  "log": { "level": "warn" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "ep-awg-srv",
      "system": false,
      "mtu": 1408,
      "listen_port": 51821,
      "address": ["10.202.0.1/24"],
      "private_key": "$AWG_SRV_PRIV",
      "peers": [
        { "public_key": "$AWG_CLI_PUB", "allowed_ips": ["10.202.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["ep-awg-srv"], "outbound": "direct" }] }
}
EOF

  cat > "$TMPDIR_E2E/g6_awg_cli.json" <<EOF
{
  "log": { "level": "warn" },
  "inbounds": [
    { "type": "socks", "tag": "socks-awg", "listen": "127.0.0.1", "listen_port": 1081 }
  ],
  "endpoints": [
    {
      "type": "awg",
      "tag": "ep-awg-cli",
      "system": false,
      "mtu": 1408,
      "address": ["10.202.0.2/32"],
      "private_key": "$AWG_CLI_PRIV",
      "peers": [
        {
          "address": "10.200.1.1",
          "port": 51821,
          "public_key": "$AWG_SRV_PUB",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["socks-awg"], "outbound": "ep-awg-cli" }] }
}
EOF

  ip netns exec ns_srv "$BIN" run -c "$TMPDIR_E2E/g6_wg_srv.json" >"$TMPDIR_E2E/g6_wg_srv.log" 2>&1 &
  track_pid $!
  ip netns exec ns_srv "$BIN" run -c "$TMPDIR_E2E/g6_awg_srv.json" >"$TMPDIR_E2E/g6_awg_srv.log" 2>&1 &
  track_pid $!
  sleep 0.4
  ip netns exec ns_cli "$BIN" run -c "$TMPDIR_E2E/g6_wg_cli.json" >"$TMPDIR_E2E/g6_wg_cli.log" 2>&1 &
  track_pid $!
  ip netns exec ns_cli "$BIN" run -c "$TMPDIR_E2E/g6_awg_cli.json" >"$TMPDIR_E2E/g6_awg_cli.log" 2>&1 &
  track_pid $!

  wait_tcp_port ns_cli 127.0.0.1 1080 || die "WG SOCKS port 1080 never opened in g6"
  wait_tcp_port ns_cli 127.0.0.1 1081 || die "AWG SOCKS port 1081 never opened in g6"

  # Verify wire-packet layout & exact size identity between built-in wireguard (port 51820) and clean awg (port 51821)
  ip netns exec ns_srv tcpdump --immediate-mode -i veth-srv -n -s 0 -U -w "$TMPDIR_E2E/g6_wg.pcap" "udp port 51820" >"$TMPDIR_E2E/g6_wg_td.log" 2>&1 &
  local td_wg=$!
  track_pid $td_wg
  for _ in $(seq 1 40); do
    grep -q "listening on" "$TMPDIR_E2E/g6_wg_td.log" 2>/dev/null && break
    sleep 0.05
  done
  ip netns exec ns_cli python3 "$HELPER" udp-probe --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9001 --sizes 64,128,300,700,1100 --count 5 --timeout 15
  sleep 0.3
  kill -INT "$td_wg" 2>/dev/null || true
  wait "$td_wg" 2>/dev/null || true

  ip netns exec ns_srv tcpdump --immediate-mode -i veth-srv -n -s 0 -U -w "$TMPDIR_E2E/g6_awg.pcap" "udp port 51821" >"$TMPDIR_E2E/g6_awg_td.log" 2>&1 &
  local td_awg=$!
  track_pid $td_awg
  for _ in $(seq 1 40); do
    grep -q "listening on" "$TMPDIR_E2E/g6_awg_td.log" 2>/dev/null && break
    sleep 0.05
  done
  ip netns exec ns_cli python3 "$HELPER" udp-probe --socks 127.0.0.1:1081 --dst-ip 198.51.100.10 --dst-port 9001 --sizes 64,128,300,700,1100 --count 5 --timeout 15
  sleep 0.3
  kill -INT "$td_awg" 2>/dev/null || true
  wait "$td_awg" 2>/dev/null || true

  python3 "$HELPER" compare-pcaps \
    --ref-pcap "$TMPDIR_E2E/g6_wg.pcap" \
    --ours-pcap "$TMPDIR_E2E/g6_awg.pcap" \
    --ref-port 51820 \
    --ours-port 51821 \
    --expect-exact-transport-sizes

  # Warm up both tunnels (4 MiB each)
  ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 4194304 --timeout 30
  ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1081 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 4194304 --timeout 30

  local wg_samples=()
  local awg_samples=()
  for run in 1 2 3 4 5; do
    local out_wg out_awg mib_wg mib_awg
    if [ $((run % 2)) -eq 1 ]; then
      out_wg="$(ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 33554432 --timeout 90)"
      mib_wg="$(echo "$out_wg" | sed -n 's/.*mib_s=\([0-9.]*\).*/\1/p')"
      [ -n "$mib_wg" ] || die "failed to parse wireguard mib_s from: $out_wg"

      out_awg="$(ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1081 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 33554432 --timeout 90)"
      mib_awg="$(echo "$out_awg" | sed -n 's/.*mib_s=\([0-9.]*\).*/\1/p')"
      [ -n "$mib_awg" ] || die "failed to parse awg mib_s from: $out_awg"
    else
      out_awg="$(ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1081 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 33554432 --timeout 90)"
      mib_awg="$(echo "$out_awg" | sed -n 's/.*mib_s=\([0-9.]*\).*/\1/p')"
      [ -n "$mib_awg" ] || die "failed to parse awg mib_s from: $out_awg"

      out_wg="$(ip netns exec ns_cli python3 "$HELPER" bench-tcp --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 33554432 --timeout 90)"
      mib_wg="$(echo "$out_wg" | sed -n 's/.*mib_s=\([0-9.]*\).*/\1/p')"
      [ -n "$mib_wg" ] || die "failed to parse wireguard mib_s from: $out_wg"
    fi

    log "g6 round=$run: wg=${mib_wg} MiB/s, awg=${mib_awg} MiB/s"
    wg_samples+=("$mib_wg")
    awg_samples+=("$mib_awg")
  done

  read -r wg_med awg_med ratio paired_med <<< "$(python3 - "${wg_samples[*]}" "${awg_samples[*]}" <<'PY'
import statistics, sys
wg = [float(x) for x in sys.argv[1].split()]
awg = [float(x) for x in sys.argv[2].split()]
wg_med = statistics.median(wg)
awg_med = statistics.median(awg)
ratio = (awg_med / wg_med) if wg_med > 0 else 0.0
paired_med = statistics.median([a / w for w, a in zip(wg, awg)])
print(f"{wg_med:.2f} {awg_med:.2f} {ratio:.4f} {paired_med:.4f}")
PY
)"
  log "THROUGHPUT_PARITY wg_mib_s=$wg_med awg_plain_mib_s=$awg_med ratio=$ratio paired_median_ratio=$paired_med"
  python3 -c "import sys; r=float('$paired_med'); sys.exit(0 if r >= 0.85 else 1)" \
    || die "clean awg throughput parity below threshold: paired_median_ratio=$paired_med (wg=$wg_med, awg=$awg_med, ratio=$ratio)"
}

main() {
  if [ "$(id -u)" -ne 0 ]; then
    die "must run as root (use sudo)"
  fi
  [ -x "$BIN" ] || die "binary not executable at $BIN"

  group1_awg31_wire_and_profiles
  group2_original_wg_regression
  group3_multipeer_server_roaming_both_stacks
  group4_nested_awg_and_mtu1500
  group5_race_shutdown_and_link_flap
  group6_plain_wg_throughput_parity

  reset_netns
  log "ALL 6 E2E GROUPS PASSED SUCCESSFULLY"
}

main "$@"
