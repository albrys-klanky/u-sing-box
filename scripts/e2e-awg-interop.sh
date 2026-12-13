#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HELPER="$SCRIPT_DIR/e2e_awg_helper.py"

export PATH="/usr/local/go/bin:$PATH"

ORACLE_REPO="https://github.com/amnezia-vpn/amneziawg-go.git"
ORACLE_TAG="v3.1.20261116"
ORACLE_SHA="08fe3d33bbb116be09a6183d02609311b8b0c9e8"

BIN="${BIN:-/tmp/u-sing-box-e2e}"
AWG_ORACLE_BIN="${AWG_ORACLE_BIN:-}"

TMPDIR_INTEROP="$(mktemp -d)"
BG_PIDS=()
NETNS_LIST=()

log() {
  echo "[E2E-INTEROP] $*" >&2
}

die() {
  echo "[E2E-INTEROP][FAIL] $*" >&2
  for lf in "$TMPDIR_INTEROP"/*.log; do
    if [ -f "$lf" ]; then
      echo "=== LOG: $lf ===" >&2
      tail -n 60 "$lf" >&2 || true
    fi
  done
  exit 1
}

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
  rm -f /var/run/amneziawg/awgo*.sock || true
  for ns in "${NETNS_LIST[@]:-}"; do
    ip netns del "$ns" 2>/dev/null || true
  done
  NETNS_LIST=()
}

cleanup() {
  local rc=$?
  set +e
  if [ "$rc" -ne 0 ]; then
    for lf in "$TMPDIR_INTEROP"/*.log; do
      if [ -f "$lf" ]; then
        echo "=== LOG: $lf ===" >&2
        tail -n 80 "$lf" >&2 || true
      fi
    done
  fi
  reset_netns
  rm -rf "$TMPDIR_INTEROP"
  exit "$rc"
}
trap cleanup EXIT INT TERM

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
  local out priv pub
  out="$("$BIN" generate wg-keypair)"
  priv="$(echo "$out" | awk -F': ' '/PrivateKey:/{print $2}')"
  pub="$(echo "$out" | awk -F': ' '/PublicKey:/{print $2}')"
  printf '%s %s\n' "$priv" "$pub"
}

b64_to_hex() {
  python3 -c 'import base64,sys; print(base64.b64decode(sys.argv[1]).hex())' "$1"
}

gen_hpk() {
  python3 "$HELPER" gen-hpk
}

wait_tcp_port() {
  local ns="$1" ip="$2" port="$3"
  for _ in $(seq 1 80); do
    if ip netns exec "$ns" python3 -c "import socket; s=socket.socket(); s.settimeout(0.2); s.connect(('$ip', $port)); s.close()" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  return 1
}

wait_uapi_sock() {
  local iface="$1"
  for _ in $(seq 1 80); do
    if [ -S "/var/run/amneziawg/${iface}.sock" ]; then
      return 0
    fi
    sleep 0.1
  done
  die "UAPI socket /var/run/amneziawg/${iface}.sock never appeared"
}

awg_uapi_set() {
  local iface="$1"
  local cfg="$2"
  python3 - "/var/run/amneziawg/${iface}.sock" "$cfg" <<'PY'
import socket, sys

sock_path = sys.argv[1]
payload = "set=1\n" + sys.argv[2].strip() + "\n\n"
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10.0)
s.connect(sock_path)
s.sendall(payload.encode("utf-8"))
buf = b""
while b"\n\n" not in buf:
    chunk = s.recv(4096)
    if not chunk:
        break
    buf += chunk
s.close()
resp = buf.decode("utf-8", errors="replace")
if "errno=0" not in resp:
    raise RuntimeError(f"amneziawg-go UAPI set failed on {sock_path}: {resp!r}")
PY
}

start_oracle_iface() {
  local label="$1"
  local ns="$2"
  local iface="$3"
  local cidr="$4"
  local mtu="$5"
  local uapi_cfg="$6"

  rm -f "/var/run/amneziawg/${iface}.sock"
  ip netns exec "$ns" env LOG_LEVEL=verbose "$AWG_ORACLE_BIN" -f "$iface" >"$TMPDIR_INTEROP/${label}_${iface}.log" 2>&1 &
  track_pid $!
  wait_uapi_sock "$iface"
  awg_uapi_set "$iface" "$uapi_cfg"
  ip netns exec "$ns" ip link set dev "$iface" mtu "$mtu"
  ip netns exec "$ns" ip addr add "$cidr" dev "$iface"
  ip netns exec "$ns" ip link set dev "$iface" up
}

ensure_oracle() {
  if [ -n "$AWG_ORACLE_BIN" ] && [ -x "$AWG_ORACLE_BIN" ]; then
    log "Using prebuilt amneziawg-go oracle: $AWG_ORACLE_BIN"
    return 0
  fi
  log "Cloning and building official amneziawg-go ($ORACLE_TAG)..."
  rm -rf "$TMPDIR_INTEROP/amneziawg-go-src"
  git clone --depth 1 --branch "$ORACLE_TAG" "$ORACLE_REPO" "$TMPDIR_INTEROP/amneziawg-go-src" >/dev/null 2>&1
  local got_sha
  got_sha="$(git -C "$TMPDIR_INTEROP/amneziawg-go-src" rev-parse HEAD)"
  [ "$got_sha" = "$ORACLE_SHA" ] || die "amneziawg-go SHA mismatch: got=$got_sha want=$ORACLE_SHA"
  (
    cd "$TMPDIR_INTEROP/amneziawg-go-src"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$TMPDIR_INTEROP/amneziawg-go" .
  )
  AWG_ORACLE_BIN="$TMPDIR_INTEROP/amneziawg-go"
  log "Built official amneziawg-go oracle ($got_sha) at $AWG_ORACLE_BIN"
}

# ==============================================================================
# Scenario 1: u-sing-box awg server <-> amneziawg-go client (AWG 3.1 + AWG 2.0)
# ==============================================================================
scenario1_singbox_server_to_oracle_client() {
  local profile="$1"
  log "=== Scenario 1 ($profile): u-sing-box awg server <-> amneziawg-go client ==="
  reset_netns
  create_ns ns_srv
  create_ns ns_cli
  link_veth_mtu1500 ns_srv veth-srv 10.200.1.1/24 ns_cli veth-cli 10.200.1.2/24
  add_dummy_target ns_srv 198.51.100.10/32
  set_default_route ns_srv veth-srv 10.200.1.254
  set_default_route ns_cli veth-cli 10.200.1.1

  read -r SRV_PRIV SRV_PUB <<< "$(gen_kp)"
  read -r CLI_PRIV CLI_PUB <<< "$(gen_kp)"
  local SRV_PUB_HEX CLI_PRIV_HEX CLI_PUB_HEX
  SRV_PUB_HEX="$(b64_to_hex "$SRV_PUB")"
  CLI_PRIV_HEX="$(b64_to_hex "$CLI_PRIV")"
  CLI_PUB_HEX="$(b64_to_hex "$CLI_PUB")"

  local hpk_b64="" hpk_hex="" sb_awg_json="" oracle_uapi="" pcap="" tcpdump_pid=""
  if [ "$profile" = "awg31" ]; then
    hpk_b64="$(gen_hpk)"
    hpk_hex="$(b64_to_hex "$hpk_b64")"
    sb_awg_json="$(cat <<EOF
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
      "header_protection_key": "$hpk_b64",
      "content_padding_addition": "8-32",
      "random_trailers": true,
      "disable_cookies": true,
      "rekey_after_time": 60,
      "rekey_timeout": 2,
      "reject_after_time": 120,
      "keepalive_timeout": 5,
      "max_handshake_attempts": 10,
EOF
)"
    oracle_uapi="$(cat <<EOF
private_key=$CLI_PRIV_HEX
jc=4
jmin=32
jmax=120
s1=16
s2=16
s3=16
s4=16
h1=10000-20000
h2=20001-30000
h3=30001-40000
h4=40001-50000
i1=<b 0x474554202f2048545450><t><r 8>
i2=<rc 12>
i3=<rd 10>
i4=<r 16>
i5=<b 0xfeedface>
header_protection_key=$hpk_hex
content_padding_addition=8-32
random_trailers=1
disable_cookies=1
rekey_after_time=60
rekey_timeout=2
reject_after_time=120
keepalive_timeout=5
max_handshake_attempts=10
public_key=$SRV_PUB_HEX
endpoint=10.200.1.1:51820
persistent_keepalive_interval=15-25
allowed_ip=0.0.0.0/0
EOF
)"
    pcap="$TMPDIR_INTEROP/s1_${profile}.pcap"
  else
    sb_awg_json="$(cat <<EOF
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
    oracle_uapi="$(cat <<EOF
private_key=$CLI_PRIV_HEX
jc=3
jmin=40
jmax=90
s1=15
s2=18
s3=20
s4=24
h1=1000-2000
h2=2001-3000
h3=3001-4000
h4=4001-5000
i1=<b 0xdeadbeef><r 8>
i2=<rc 6>
public_key=$SRV_PUB_HEX
endpoint=10.200.1.1:51820
allowed_ip=0.0.0.0/0
EOF
)"
  fi

  ip netns exec ns_srv python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_INTEROP/s1_${profile}_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_srv 127.0.0.1 9000 || die "echo server failed in scenario 1 ($profile)"

  if [ -n "$pcap" ]; then
    ip netns exec ns_srv tcpdump -i veth-srv -n -U -w "$pcap" udp port 51820 >"$TMPDIR_INTEROP/s1_${profile}_tcpdump.log" 2>&1 &
    tcpdump_pid=$!
    track_pid "$tcpdump_pid"
    sleep 0.3
  fi

  cat > "$TMPDIR_INTEROP/s1_${profile}_srv.json" <<EOF
{
  "log": { "level": "info" },
  "endpoints": [
    {
      "type": "awg",
      "tag": "ep-srv",
      "system": false,
      "mtu": 1380,
      "listen_port": 51820,
      "address": ["10.201.0.1/24"],
      "private_key": "$SRV_PRIV",
      ${sb_awg_json}
      "peers": [
        { "public_key": "$CLI_PUB", "allowed_ips": ["10.201.0.2/32"] }
      ]
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }],
  "route": { "rules": [{ "inbound": ["ep-srv"], "outbound": "direct" }] }
}
EOF

  ip netns exec ns_srv "$BIN" run -c "$TMPDIR_INTEROP/s1_${profile}_srv.json" >"$TMPDIR_INTEROP/s1_${profile}_srv.log" 2>&1 &
  track_pid $!
  sleep 0.4

  start_oracle_iface "s1_${profile}" ns_cli awgoc0 "10.201.0.2/24" 1380 "$oracle_uapi"
  ip netns exec ns_cli ip route replace 198.51.100.10/32 dev awgoc0

  ip netns exec ns_cli python3 "$HELPER" tcp-check --src-ip 10.201.0.2 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 262144 --timeout 30
  ip netns exec ns_cli python3 "$HELPER" udp-check --src-ip 10.201.0.2 --dst-ip 198.51.100.10 --dst-port 9001 --count 32 --size 900 --timeout 20

  if [ -n "$tcpdump_pid" ]; then
    sleep 0.2
    kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true
    python3 "$HELPER" verify-pcap --pcap "$pcap" --port 51820 --i1-hex "474554202f2048545450" --i5-hex "feedface" --jc 4 --jmin 32 --jmax 120 --min-init-len 164 \
      --hpk "$hpk_b64" --s1 16 --s2 16 --s3 16 --s4 16 --h1 10000-20000 --h2 20001-30000 --h3 30001-40000 --h4 40001-50000 --expect-trailers
  fi
}

# ==============================================================================
# Scenario 2: amneziawg-go server <-> u-sing-box awg client (AWG 3.1 + AWG 2.0)
# ==============================================================================
scenario2_oracle_server_to_singbox_client() {
  local profile="$1"
  log "=== Scenario 2 ($profile): amneziawg-go server <-> u-sing-box awg client ==="
  reset_netns
  create_ns ns_srv
  create_ns ns_cli
  link_veth_mtu1500 ns_srv veth-srv 10.200.1.1/24 ns_cli veth-cli 10.200.1.2/24
  add_dummy_target ns_srv 198.51.100.10/32
  set_default_route ns_srv veth-srv 10.200.1.254
  set_default_route ns_cli veth-cli 10.200.1.1

  read -r SRV_PRIV SRV_PUB <<< "$(gen_kp)"
  read -r CLI_PRIV CLI_PUB <<< "$(gen_kp)"
  local SRV_PRIV_HEX CLI_PUB_HEX
  SRV_PRIV_HEX="$(b64_to_hex "$SRV_PRIV")"
  CLI_PUB_HEX="$(b64_to_hex "$CLI_PUB")"

  local hpk_b64="" hpk_hex="" sb_awg_json="" pka_json="" oracle_uapi="" pcap="" tcpdump_pid=""
  if [ "$profile" = "awg31" ]; then
    hpk_b64="$(gen_hpk)"
    hpk_hex="$(b64_to_hex "$hpk_b64")"
    pka_json='"persistent_keepalive_interval": "15-25",'
    sb_awg_json="$(cat <<EOF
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
      "header_protection_key": "$hpk_b64",
      "content_padding_addition": "8-32",
      "random_trailers": true,
      "disable_cookies": true,
      "rekey_after_time": 60,
      "rekey_timeout": 2,
      "reject_after_time": 120,
      "keepalive_timeout": 5,
      "max_handshake_attempts": 10,
EOF
)"
    oracle_uapi="$(cat <<EOF
private_key=$SRV_PRIV_HEX
listen_port=51820
jc=4
jmin=32
jmax=120
s1=16
s2=16
s3=16
s4=16
h1=10000-20000
h2=20001-30000
h3=30001-40000
h4=40001-50000
i1=<b 0x474554202f2048545450><t><r 8>
i2=<rc 12>
i3=<rd 10>
i4=<r 16>
i5=<b 0xfeedface>
header_protection_key=$hpk_hex
content_padding_addition=8-32
random_trailers=1
disable_cookies=1
rekey_after_time=60
rekey_timeout=2
reject_after_time=120
keepalive_timeout=5
max_handshake_attempts=10
public_key=$CLI_PUB_HEX
allowed_ip=10.201.0.2/32
EOF
)"
    pcap="$TMPDIR_INTEROP/s2_${profile}.pcap"
  else
    sb_awg_json="$(cat <<EOF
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
    oracle_uapi="$(cat <<EOF
private_key=$SRV_PRIV_HEX
listen_port=51820
jc=3
jmin=40
jmax=90
s1=15
s2=18
s3=20
s4=24
h1=1000-2000
h2=2001-3000
h3=3001-4000
h4=4001-5000
i1=<b 0xdeadbeef><r 8>
i2=<rc 6>
public_key=$CLI_PUB_HEX
allowed_ip=10.201.0.2/32
EOF
)"
  fi

  ip netns exec ns_srv python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_INTEROP/s2_${profile}_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_srv 127.0.0.1 9000 || die "echo server failed in scenario 2 ($profile)"

  if [ -n "$pcap" ]; then
    ip netns exec ns_srv tcpdump -i veth-srv -n -U -w "$pcap" udp port 51820 >"$TMPDIR_INTEROP/s2_${profile}_tcpdump.log" 2>&1 &
    tcpdump_pid=$!
    track_pid "$tcpdump_pid"
    sleep 0.3
  fi

  start_oracle_iface "s2_${profile}" ns_srv awgos0 "10.201.0.1/24" 1380 "$oracle_uapi"

  cat > "$TMPDIR_INTEROP/s2_${profile}_cli.json" <<EOF
{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "awg",
      "tag": "ep-cli",
      "system": false,
      "mtu": 1380,
      "address": ["10.201.0.2/32"],
      "private_key": "$CLI_PRIV",
      ${sb_awg_json}
      "peers": [
        {
          "address": "10.200.1.1",
          "port": 51820,
          "public_key": "$SRV_PUB",
          ${pka_json}
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": { "rules": [{ "inbound": ["socks-in"], "outbound": "ep-cli" }] }
}
EOF

  ip netns exec ns_cli "$BIN" run -c "$TMPDIR_INTEROP/s2_${profile}_cli.json" >"$TMPDIR_INTEROP/s2_${profile}_cli.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_cli 127.0.0.1 1080 || die "SOCKS never opened in scenario 2 ($profile)"

  ip netns exec ns_cli python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 262144 --timeout 30
  ip netns exec ns_cli python3 "$HELPER" udp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9001 --count 32 --size 900 --timeout 20

  if [ -n "$tcpdump_pid" ]; then
    sleep 0.2
    kill -INT "$tcpdump_pid" 2>/dev/null || true
    wait "$tcpdump_pid" 2>/dev/null || true
    python3 "$HELPER" verify-pcap --pcap "$pcap" --port 51820 --i1-hex "474554202f2048545450" --i5-hex "feedface" --jc 4 --jmin 32 --jmax 120 --min-init-len 164 \
      --hpk "$hpk_b64" --s1 16 --s2 16 --s3 16 --s4 16 --h1 10000-20000 --h2 20001-30000 --h3 30001-40000 --h4 40001-50000 --expect-trailers
  fi
}

# ==============================================================================
# Scenario 3: u-sing-box nested awg servers <-> amneziawg-go nested client
# ==============================================================================
scenario3_singbox_nested_servers_to_oracle_nested_client() {
  log "=== Scenario 3: u-sing-box nested awg servers <-> amneziawg-go nested client (AWG 3.1) ==="
  reset_netns
  create_ns ns_cli
  create_ns ns_hop1
  create_ns ns_hop2
  link_veth_mtu1500 ns_cli veth-c 10.202.1.2/24 ns_hop1 veth-h1a 10.202.1.1/24
  link_veth_mtu1500 ns_hop1 veth-h1b 10.202.2.1/24 ns_hop2 veth-h2 10.202.2.2/24
  add_dummy_target ns_hop2 198.51.100.10/32
  # NOTE: ns_cli has NO route to 10.202.2.0/24 or default route via veth-c; inner AWG MUST traverse awgoout.
  set_default_route ns_hop1 veth-h1b 10.202.2.2
  set_default_route ns_hop2 veth-h2 10.202.2.1

  read -r CLI_OUT_PRIV CLI_OUT_PUB <<< "$(gen_kp)"
  read -r HOP1_PRIV HOP1_PUB <<< "$(gen_kp)"
  read -r CLI_IN_PRIV CLI_IN_PUB <<< "$(gen_kp)"
  read -r HOP2_PRIV HOP2_PUB <<< "$(gen_kp)"

  local hpk_out_b64 hpk_in_b64 hpk_out_hex hpk_in_hex
  hpk_out_b64="$(gen_hpk)"
  hpk_in_b64="$(gen_hpk)"
  hpk_out_hex="$(b64_to_hex "$hpk_out_b64")"
  hpk_in_hex="$(b64_to_hex "$hpk_in_b64")"

  ip netns exec ns_hop2 python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_INTEROP/s3_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_hop2 127.0.0.1 9000 || die "echo server failed in scenario 3"

  cat > "$TMPDIR_INTEROP/s3_hop1.json" <<EOF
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
      "i1": "<b 0x4f555431><r 6>",
      "header_protection_key": "$hpk_out_b64",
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

  cat > "$TMPDIR_INTEROP/s3_hop2.json" <<EOF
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
      "i1": "<b 0x494e4e31><r 6>",
      "header_protection_key": "$hpk_in_b64",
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

  ip netns exec ns_hop2 "$BIN" run -c "$TMPDIR_INTEROP/s3_hop2.json" >"$TMPDIR_INTEROP/s3_hop2.log" 2>&1 &
  track_pid $!
  ip netns exec ns_hop1 "$BIN" run -c "$TMPDIR_INTEROP/s3_hop1.json" >"$TMPDIR_INTEROP/s3_hop1.log" 2>&1 &
  track_pid $!
  sleep 0.5

  local out_uapi in_uapi
  out_uapi="$(cat <<EOF
private_key=$(b64_to_hex "$CLI_OUT_PRIV")
jc=2
jmin=24
jmax=60
s1=16
s2=16
s3=16
s4=16
h1=1100-1900
h2=2100-2900
h3=3100-3900
h4=4100-4900
i1=<b 0x4f555431><r 6>
header_protection_key=$hpk_out_hex
random_trailers=1
public_key=$(b64_to_hex "$HOP1_PUB")
endpoint=10.202.1.1:51820
allowed_ip=10.210.0.0/24
allowed_ip=10.202.2.2/32
EOF
)"
  start_oracle_iface "s3" ns_cli awgoout "10.210.0.2/24" 1380 "$out_uapi"
  ip netns exec ns_cli ip route replace 10.202.2.2/32 dev awgoout

  in_uapi="$(cat <<EOF
private_key=$(b64_to_hex "$CLI_IN_PRIV")
jc=2
jmin=20
jmax=50
s1=16
s2=16
s3=16
s4=16
h1=11000-11900
h2=12100-12900
h3=13100-13900
h4=14100-14900
i1=<b 0x494e4e31><r 6>
header_protection_key=$hpk_in_hex
random_trailers=1
public_key=$(b64_to_hex "$HOP2_PUB")
endpoint=10.202.2.2:51821
allowed_ip=0.0.0.0/0
EOF
)"
  start_oracle_iface "s3" ns_cli awgoin "10.220.0.2/24" 1280 "$in_uapi"
  ip netns exec ns_cli ip route replace 198.51.100.10/32 dev awgoin

  ip netns exec ns_cli python3 "$HELPER" tcp-check --src-ip 10.220.0.2 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 2097152 --chunk 16384 --timeout 45
  ip netns exec ns_cli python3 "$HELPER" udp-check --src-ip 10.220.0.2 --dst-ip 198.51.100.10 --dst-port 9001 --count 50 --size 1000 --timeout 25
}

# ==============================================================================
# Scenario 4: amneziawg-go nested servers <-> u-sing-box nested detour client
# ==============================================================================
scenario4_oracle_nested_servers_to_singbox_detour_client() {
  log "=== Scenario 4: amneziawg-go nested servers <-> u-sing-box nested detour client (AWG 3.1) ==="
  reset_netns
  create_ns ns_cli
  create_ns ns_hop1
  create_ns ns_hop2
  link_veth_mtu1500 ns_cli veth-c 10.202.1.2/24 ns_hop1 veth-h1a 10.202.1.1/24
  link_veth_mtu1500 ns_hop1 veth-h1b 10.202.2.1/24 ns_hop2 veth-h2 10.202.2.2/24
  add_dummy_target ns_hop2 198.51.100.10/32
  # Keep DefaultInterfaceMonitor healthy on ns_cli while strictly blackholing inner server/target routes so inner AWG MUST traverse awg-outer.
  set_default_route ns_cli veth-c 10.202.1.254
  ip netns exec ns_cli ip route replace blackhole 10.202.2.0/24
  ip netns exec ns_cli ip route replace blackhole 198.51.100.10/32
  ip netns exec ns_hop1 sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.veth-h1a.rp_filter=0 net.ipv4.conf.veth-h1b.rp_filter=0
  ip netns exec ns_hop2 sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.veth-h2.rp_filter=0
  ip netns exec ns_hop2 ip route replace 10.210.0.0/24 via 10.202.2.1 dev veth-h2

  read -r CLI_OUT_PRIV CLI_OUT_PUB <<< "$(gen_kp)"
  read -r HOP1_PRIV HOP1_PUB <<< "$(gen_kp)"
  read -r CLI_IN_PRIV CLI_IN_PUB <<< "$(gen_kp)"
  read -r HOP2_PRIV HOP2_PUB <<< "$(gen_kp)"

  local hpk_out_b64 hpk_in_b64 hpk_out_hex hpk_in_hex
  hpk_out_b64="$(gen_hpk)"
  hpk_in_b64="$(gen_hpk)"
  hpk_out_hex="$(b64_to_hex "$hpk_out_b64")"
  hpk_in_hex="$(b64_to_hex "$hpk_in_b64")"

  ip netns exec ns_hop2 python3 "$HELPER" echo-server --bind 0.0.0.0 --tcp-port 9000 --udp-port 9001 >"$TMPDIR_INTEROP/s4_echo.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_hop2 127.0.0.1 9000 || die "echo server failed in scenario 4"

  local hop1_uapi hop2_uapi
  hop1_uapi="$(cat <<EOF
private_key=$(b64_to_hex "$HOP1_PRIV")
listen_port=51820
jc=2
jmin=24
jmax=60
s1=16
s2=16
s3=16
s4=16
h1=1100-1900
h2=2100-2900
h3=3100-3900
h4=4100-4900
i1=<b 0x4f555431><r 6>
header_protection_key=$hpk_out_hex
random_trailers=1
public_key=$(b64_to_hex "$CLI_OUT_PUB")
allowed_ip=10.210.0.2/32
EOF
)"
  start_oracle_iface "s4" ns_hop1 awgoout "10.210.0.1/24" 1380 "$hop1_uapi"
  ip netns exec ns_hop1 sysctl -qw net.ipv4.conf.awgoout.rp_filter=0

  hop2_uapi="$(cat <<EOF
private_key=$(b64_to_hex "$HOP2_PRIV")
listen_port=51821
jc=2
jmin=20
jmax=50
s1=16
s2=16
s3=16
s4=16
h1=11000-11900
h2=12100-12900
h3=13100-13900
h4=14100-14900
i1=<b 0x494e4e31><r 6>
header_protection_key=$hpk_in_hex
random_trailers=1
public_key=$(b64_to_hex "$CLI_IN_PUB")
allowed_ip=10.220.0.2/32
EOF
)"
  start_oracle_iface "s4" ns_hop2 awgoin "10.220.0.1/24" 1280 "$hop2_uapi"
  ip netns exec ns_hop2 sysctl -qw net.ipv4.conf.awgoin.rp_filter=0

  cat > "$TMPDIR_INTEROP/s4_cli.json" <<EOF
{
  "log": { "level": "info" },
  "inbounds": [
    { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "awg",
      "tag": "awg-outer",
      "mtu": 1380,
      "address": ["10.210.0.2/32"],
      "private_key": "$CLI_OUT_PRIV",
      "jc": 2, "jmin": 24, "jmax": 60,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "i1": "<b 0x4f555431><r 6>",
      "header_protection_key": "$hpk_out_b64",
      "random_trailers": true,
      "peers": [
        {
          "address": "10.202.1.1",
          "port": 51820,
          "public_key": "$HOP1_PUB",
          "allowed_ips": ["10.210.0.0/24", "10.202.2.0/24"]
        }
      ]
    },
    {
      "type": "awg",
      "tag": "awg-inner",
      "mtu": 1280,
      "detour": "awg-outer",
      "address": ["10.220.0.2/32"],
      "private_key": "$CLI_IN_PRIV",
      "jc": 2, "jmin": 20, "jmax": 50,
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "11000-11900", "h2": "12100-12900", "h3": "13100-13900", "h4": "14100-14900",
      "i1": "<b 0x494e4e31><r 6>",
      "header_protection_key": "$hpk_in_b64",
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
  ],
  "route": { "rules": [{ "inbound": ["socks-in"], "outbound": "awg-inner" }] }
}
EOF

  ip netns exec ns_cli "$BIN" run -c "$TMPDIR_INTEROP/s4_cli.json" >"$TMPDIR_INTEROP/s4_cli.log" 2>&1 &
  track_pid $!
  wait_tcp_port ns_cli 127.0.0.1 1080 || die "SOCKS never opened in scenario 4"

  ip netns exec ns_cli python3 "$HELPER" tcp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9000 --bytes 2097152 --chunk 16384 --timeout 45
  ip netns exec ns_cli python3 "$HELPER" udp-check --socks 127.0.0.1:1080 --dst-ip 198.51.100.10 --dst-port 9001 --count 50 --size 1000 --timeout 25
}

main() {
  if [ "$(id -u)" -ne 0 ]; then
    die "must run as root (use sudo)"
  fi
  [ -x "$BIN" ] || die "binary not executable at $BIN"

  ensure_oracle
  scenario1_singbox_server_to_oracle_client awg31
  scenario1_singbox_server_to_oracle_client awg20
  scenario2_oracle_server_to_singbox_client awg31
  scenario2_oracle_server_to_singbox_client awg20
  scenario3_singbox_nested_servers_to_oracle_nested_client
  scenario4_oracle_nested_servers_to_singbox_detour_client

  reset_netns
  log "ALL 4 AMNEZIAWG-GO INTEROP SCENARIOS PASSED SUCCESSFULLY"
}

main "$@"
