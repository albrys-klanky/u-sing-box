# AmneziaWG 3.1 (`sing-box-awg`) Implementation Report

## 1. Upstream Versions & Commits

| Component | Repository / Module | Version / Tag | Exact Commit SHA |
|---|---|---|---|
| Base application | `SagerNet/sing-box` | `v1.14.9` | `45705f2fd5aaece9b64ee55802b5ec04e658c6a0` |
| WireGuard baseline engine (forked by `./third_party/wireguard-awg` & used directly by untouched `"wireguard"`) | `SagerNet/wireguard-go` | `v0.0.8-0.20261125120826-afd160a056dc` | `afd160a056dc45a17d04fad4c4647fa7144f00c5` |
| External black-box interop oracle (Stage 3B only, removed after testing) | `amnezia-vpn/amneziawg-go` | `v3.1.20261116` | `08fe3d33bbb116be09a6183d02609311b8b0c9e8` |
| Local hybrid AWG 3.1 engine | `./third_party/wireguard-awg` (`github.com/local/wireguard-awg`) | Local fork module in this repo | Committed on `feat/amneziawg-3.1` |

**Supply-chain & licensing rules:**
- Zero third-party forks were used or imported.
- Original `wireguard` (`transport/wireguard/` and `protocol/wireguard/`) was **not modified** and has no `go.mod` `replace` rule.
- Derivative builds use `sing-box-awg` with version `1.14.9-awg3.1-fork` and GPLv3 fork notice in `README.md`.

---

## 2. File Inventory & Original `wireguard` Isolation

### Modified `sing-box` Files (only 4 tracked upstream files)
- `go.mod` — added `require github.com/local/wireguard-awg v0.0.0` and `replace github.com/local/wireguard-awg => ./third_party/wireguard-awg` (no `replace` on `github.com/sagernet/wireguard-go`)
- `constant/proxy.go` — added `TypeAmneziaWG = "amneziawg"`
- `include/registry.go` — registered `amneziawg` endpoint options/builder hooks
- `README.md` — added GPLv3 fork identification notice

### Added `sing-box` Files (`with_awg` build-tagged)
- `option/amneziawg.go`, `option/amneziawg_test.go` — `AmneziaWGEndpointOptions`, `AmneziaWGPeer`, `AWGUint16Range`, `AWGUint32Range`, JSON Schema descriptors, round-trip & schema unit tests
- `include/amneziawg.go` (`//go:build with_awg`), `include/amneziawg_stub.go` (`//go:build !with_awg`)
- `transport/amneziawg/`: `endpoint.go`, `endpoint_options.go`, `endpoint_test.go`, `client_bind.go`, `device.go`, `device_stack.go`, `device_stack_gonet.go`, `device_stack_stub.go`, `device_system.go`, `device_system_stack.go`, `port.go`
- `protocol/amneziawg/`: `endpoint.go`, `endpoint_test.go`
- `third_party/wireguard-awg/` — isolated `github.com/local/wireguard-awg` fork of `SagerNet/wireguard-go` (`conn/`, `device/`, `ipc/`, `ratelimiter/`, `replay/`, `rwcancel/`, `tai64n/`, `tun/`, `go.mod`, `go.sum`) extended with independent AWG 1.0/2.0/3.1 protocol implementation + conditional `device/`-isolated WARP `reserved` support
- Docs & scripts: `DESIGN.md`, `REPORT.md`, `scripts/build-awg-linux-amd64.sh`, `scripts/e2e-awg-netns.sh`, `scripts/e2e_awg_helper.py`

### Isolation Proof
- `git diff v1.14.9 -- transport/wireguard protocol/wireguard` -> **empty (0 bytes)**
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" -deps ./protocol/wireguard` -> depends on `github.com/sagernet/wireguard-go`, **zero** `github.com/local/wireguard-awg`
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" -deps ./protocol/amneziawg` -> depends on `github.com/local/wireguard-awg`, **zero** `github.com/sagernet/wireguard-go`
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS)" -deps ./cmd/sing-box` (`!with_awg`) -> **zero** `github.com/local/wireguard-awg`

---

## 3. JSON Configuration Reference (`"type": "amneziawg"`)

### Top-Level `AmneziaWGEndpointOptions`
Base `WireGuardEndpointOptions`-compatible fields:
- `type`: `"amneziawg"` (requires `-tags with_awg`; builds without `with_awg` fail config load with `"AmneziaWG is not included in this build, rebuild with -tags with_awg"`).
- `system`: `bool` (default `false` gVisor userspace stack; `true` creates a Linux kernel TUN interface `awg*` / `name`).
- `name`: `string` (interface name when `system: true`, defaults to auto-assigned `awg*`).
- `mtu`: `uint32` (default `1408` when `s4 == 0`, else `max(1280, 1408 - s4)`).
- `address`: `[]netip.Prefix` (tunnel interface IPv4/IPv6 CIDRs).
- `private_key`: `string` (required, 32-byte base64 WireGuard private key).
- `listen_port`: `uint16` (optional UDP listen port; invalid together with non-empty `detour`).
- `peers`: `[]AmneziaWGPeer`.
- `udp_timeout`, `udp_mapping`, `udp_filtering`, `udp_nat_max`, `workers`, plus `DialerOptions` (`detour`, `domain_resolver`, `bind_interface`, `routing_mark`, etc.).

AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 top-level fields (only explicitly configured parameters are passed to `IpcSet`, preserving plain WG / AWG 1.0 / 2.0 / 3.1 compatibility):
- Junk burst (pre-initiation): `jc` (`uint16`), `jmin` (`uint16`), `jmax` (`uint16`). Validation: `jmin <= jmax`, `jmax <= MaxMessageSize - 16`, and `jmax > 0` whenever `jc > 0`.
- Random packet prefix padding sizes: `s1`, `s2`, `s3`, `s4` (`uint16`, corresponding to Initiation, Response, Cookie Reply, Transport Data).
- Message type headers: `h1`, `h2`, `h3`, `h4` (`AWGUint32Range`: integer `N`, string `"N"`, `"MIN-MAX"`, or `"(off)"`). Validation: effective minimum must be `>= 1`, and the four `[min, max]` intervals of `h1..h4` must be mutually disjoint.
- Custom Protocol Signatures (CPS junk burst templates): `i1`..`i5` (`string`). Supported tags: `<b 0xHEX>` (even-length non-empty hex), `<t>` (4-byte big-endian Unix timestamp), `<r N>` (`N` random bytes, `1..1000`), `<rc N>` (`N` random ASCII letters), `<rd N>` (`N` random ASCII digits).
- `header_protection_key`: `string` (32-byte non-zero base64 ChaCha20 key). Requires `s1 >= 12`, `s2 >= 12`, `s3 >= 12`, `s4 >= 12` (12-byte random prefix acts as ChaCha20 nonce encrypting the WireGuard message header).
- `content_padding_addition`: `AWGUint16Range` (range `"min-max"` or integer extra random content padding per transport packet).
- `random_trailers`: `bool` (enables randomized trailing obfuscation bytes on handshake and transport messages within peer UDP window).
- `disable_cookies`: `bool` (disables DoS cookie-reply challenge under load).
- Timing & handshake retry tuning (`AWGUint16Range` in seconds/count): `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`.

### Peer `AmneziaWGPeer` Fields
- `address` (`string`, IP or domain), `port` (`uint16`) — optional in server mode (enables NAT & dynamic roaming peers).
- `public_key` (`string`, required 32-byte base64), `pre_shared_key` (`string`, optional 32-byte base64), `allowed_ips` (`[]netip.Prefix`, required).
- `persistent_keepalive_interval` (`AWGUint16Range`, integer or `"min-max"` range in seconds).
- `reserved` (`[]uint8`, optional 3-byte WARP client ID). Handled conditionally **only inside `device/`** when non-zero; never mutates `I1..I5` or `Jc` junk packets. Compatible with `jc/jmin/jmax`, `i1..i5`, `content_padding_addition`, `disable_cookies`, and timers; **mutually exclusive** (rejected at load time) with `s1..s4 > 0`, custom `h1..h4`, `header_protection_key`, and `random_trailers`.

### MTU Recommendations (Linux x64 VPS, Physical / veth MTU 1500)
- **Single-hop AWG:** Omit `mtu` to use the automatic default `max(1280, 1408 - s4)` (for example, `s4=16` yields `mtu=1392`; plain WG / `s4=0` yields `mtu=1408`). Leaves ample room for IP(20/40) + UDP(8) + `S4` + WG transport header(16) + AEAD tag(16) + random content padding/trailers within MTU 1500.
- **Nested AWG-in-AWG (`detour` or VPS cascade over MTU 1500):** Set outer tunnel `mtu: 1380` (with `s4 <= 24`) and inner tunnel `mtu: 1280` (verified in E2E Group 4 with 5 MiB TCP streams and 200x1100B UDP datagrams over strict MTU 1500 links with zero PMTUD blackhole).

---

## 4. Example Configs

### (a) Client Config (Full AWG 3.1 + Domain Peer + FakeIP/DNS Resolver)
```json
{
  "dns": {
    "servers": [
      { "type": "udp", "tag": "dns-direct", "server": "1.1.1.1" }
    ]
  },
  "inbounds": [
    { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "amneziawg",
      "tag": "awg-out",
      "address": ["10.201.0.2/32", "fd00:201::2/128"],
      "private_key": "<CLIENT_PRIVATE_KEY_BASE64>",
      "domain_resolver": "dns-direct",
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
      "header_protection_key": "<32_BYTE_HPK_BASE64>",
      "content_padding_addition": "16-48",
      "random_trailers": true,
      "disable_cookies": true,
      "peers": [
        {
          "address": "vpn.example.com",
          "port": 51820,
          "public_key": "<SERVER_PUBLIC_KEY_BASE64>",
          "allowed_ips": ["0.0.0.0/0", "::/0"],
          "persistent_keepalive_interval": "15-25"
        }
      ]
    }
  ],
  "route": {
    "rules": [
      { "inbound": ["socks-in"], "outbound": "awg-out" }
    ]
  }
}
```

### (b) Multi-Peer Server Config (NAT / Roaming Clients Without Static Peer IP/Port)
```json
{
  "endpoints": [
    {
      "type": "amneziawg",
      "tag": "awg-srv",
      "system": false,
      "listen_port": 51820,
      "address": ["10.201.0.1/24", "fd00:201::1/64"],
      "private_key": "<SERVER_PRIVATE_KEY_BASE64>",
      "s1": 16,
      "s2": 16,
      "s3": 16,
      "s4": 16,
      "h1": "10000-20000",
      "h2": "20001-30000",
      "h3": "30001-40000",
      "h4": "40001-50000",
      "header_protection_key": "<32_BYTE_HPK_BASE64>",
      "content_padding_addition": "16-48",
      "random_trailers": true,
      "peers": [
        { "public_key": "<PEER1_PUBLIC_KEY_BASE64>", "allowed_ips": ["10.201.0.2/32"] },
        { "public_key": "<PEER2_PUBLIC_KEY_BASE64>", "allowed_ips": ["10.201.0.3/32"] }
      ]
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "rules": [
      { "inbound": ["awg-srv"], "outbound": "direct" }
    ]
  }
}
```
*(Set `"system": true` on Linux x64 VPS if you want a kernel TUN interface named `awg*` instead of userspace gVisor.)*

### (c1) Nested AWG-in-AWG via `detour`
```json
{
  "inbounds": [
    { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 1080 }
  ],
  "endpoints": [
    {
      "type": "amneziawg",
      "tag": "awg-outer",
      "mtu": 1380,
      "address": ["10.210.0.2/32"],
      "private_key": "<OUTER_CLIENT_PRIV>",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "<OUTER_HPK>",
      "random_trailers": true,
      "peers": [
        {
          "address": "203.0.113.10",
          "port": 51820,
          "public_key": "<HOP1_PUB>",
          "allowed_ips": ["10.210.0.0/24", "198.51.100.20/32"]
        }
      ]
    },
    {
      "type": "amneziawg",
      "tag": "awg-inner",
      "mtu": 1280,
      "detour": "awg-outer",
      "address": ["10.220.0.2/32"],
      "private_key": "<INNER_CLIENT_PRIV>",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "11000-11900", "h2": "12100-12900", "h3": "13100-13900", "h4": "14100-14900",
      "header_protection_key": "<INNER_HPK>",
      "random_trailers": true,
      "peers": [
        {
          "address": "198.51.100.20",
          "port": 51821,
          "public_key": "<HOP2_PUB>",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": {
    "rules": [
      { "inbound": ["socks-in"], "outbound": "awg-inner" }
    ]
  }
}
```

### (c2) Nested AWG-in-AWG VPS Cascade (`awg-in -> route -> awg-out`)
```json
{
  "endpoints": [
    {
      "type": "amneziawg",
      "tag": "awg-in",
      "mtu": 1380,
      "listen_port": 51820,
      "address": ["10.211.0.1/24"],
      "private_key": "<VPS_IN_PRIV>",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "1100-1900", "h2": "2100-2900", "h3": "3100-3900", "h4": "4100-4900",
      "header_protection_key": "<OUTER_HPK>",
      "random_trailers": true,
      "peers": [
        { "public_key": "<CLIENT_PUB>", "allowed_ips": ["10.211.0.2/32"] }
      ]
    },
    {
      "type": "amneziawg",
      "tag": "awg-out",
      "mtu": 1280,
      "address": ["10.212.0.2/32"],
      "private_key": "<VPS_OUT_PRIV>",
      "s1": 16, "s2": 16, "s3": 16, "s4": 16,
      "h1": "21000-21900", "h2": "22100-22900", "h3": "23100-23900", "h4": "24100-24900",
      "header_protection_key": "<INNER_HPK>",
      "random_trailers": true,
      "peers": [
        {
          "address": "198.51.100.30",
          "port": 51821,
          "public_key": "<EXIT_PUB>",
          "allowed_ips": ["0.0.0.0/0"]
        }
      ]
    }
  ],
  "route": {
    "rules": [
      { "inbound": ["awg-in"], "outbound": "awg-out" }
    ]
  }
}
```

---

## 5. Build & Test Verification Summary

- **Reproducible build script:** `./scripts/build-awg-linux-amd64.sh` (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, `-tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg"`, `-ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.9-awg3.1-fork' $(cat release/LDFLAGS)"`)
- **Reproducible E2E matrix script:** `sudo ./scripts/e2e-awg-netns.sh`

### Gate 1 — Hybrid Engine (`third_party/wireguard-awg`)
- `go test -v -race -count=10 ./device` -> **PASS** (`10/10` iterations)
- `go -C third_party/wireguard-awg test -race -count=1 ./...` -> **PASS** (`device` 2.790s after final GSO handshake fix)
- `go vet ./...`, `GOOS=windows go build ./conn/... ./device/... ./tun/...`, `GOOS=darwin go build ./conn/... ./device/... ./tun/...` -> **PASS**
- Engine catches resolved in Gate 1 / Gate 3A:
  1. Blocked `RoutineReadFromTUN` reads starting at `s4=0` before `IpcSet` now realign packets in place when `s4` changes dynamically.
  2. `SendHandshakeInitiation` and `sendHandshakeBuffers` transmit `I1..I5`, `J1..Jc`, and the initiation packet individually instead of in one batch so Linux UDP GSO (`coalesceMessages`) on `veth`/NICs never coalesces masquerade/junk datagrams.

### Gate 2 — `sing-box` Integration
- `go test -v -race -count=1 -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" ./option/... ./schema/... ./transport/amneziawg/...` -> **PASS** (`option` 1.055s, `transport/amneziawg` 1.038s)
- `go test -race -count=1 -tags "with_gvisor,with_wireguard,with_awg" ./transport/amneziawg/... ./protocol/amneziawg/...` -> **PASS** (`transport/amneziawg` 1.043s, `protocol/amneziawg` 1.068s)
- `go test -v -count=1 -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" ./protocol/amneziawg/...` -> **PASS** (0.030s)
- `!with_awg` negative check: `sing-box-no-awg check` exits 1 with `AmneziaWG is not included in this build, rebuild with -tags with_awg`
- Minimal build (`-tags "with_gvisor,with_awg"`), `sing-box-awg version`, and `sing-box-awg schema` -> **PASS**

### Gate 3A — Local `ip netns` E2E Matrix (MTU 1500, All 5 Groups Passed)
1. **Group 1 (`awg31` + `tcpdump` proof, `awg20`, `awg10`, `disparate` `S1..S4`/wide `H1..H4`, `warp_reserved` + target domain resolution):** `TCP_OK` (262 KiB + 64 KiB via `echo.awg.test`), `UDP_OK` (32x900B), `PCAP_OK total_udp=444 min_len=4 max_len=1412 i1=True i5=True std_wg_plain=False` -> **PASS**
2. **Group 2 (Original `"wireguard"` regression in same binary):** `TCP_OK` 262 KiB, `UDP_OK` 32x900B -> **PASS**
3. **Group 3 (Multi-peer server `system=false` & `system=true` kernel `awg` TUN + roaming `10.200.1.2 -> 10.200.1.99` + rogue peer isolation + `route.rules`):** verified `awg*` interface creation, kernel TUN delivery (`10.201.0.1`), NAT roaming TCP/UDP, and cryptographic source-IP drop -> **PASS**
4. **Group 4 (Nested AWG-in-AWG `detour` both `inner_first` and `outer_first` orderings with domain peer + VPS `awg-in -> route -> awg-out` cascade):** 5 MiB TCP (`5242880` bytes) + `200x1100B` UDP over MTU 1500 -> **PASS**
5. **Group 5 (`-race` binary E2E + SIGINT/SIGTERM clean exit + link-flap/IP-change recovery):** zero `WARNING: DATA RACE`, clean shutdowns, full recovery after `veth-cli` down/up + IP change -> **PASS**

### Gate 3B — Black-Box Bidirectional Interop vs Official `amnezia-vpn/amneziawg-go` (`v3.1.20261116`, `08fe3d33bbb116be09a6183d02609311b8b0c9e8`)
All 6 bidirectional scenarios across UAPI `/var/run/amneziawg/<iface>.sock` passed with zero protocol changes needed:
1. `oracle_cli_sb_srv_plain`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B -> **PASS**
2. `sb_cli_oracle_srv_plain`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B -> **PASS**
3. `oracle_cli_sb_srv_awg20`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B -> **PASS**
4. `sb_cli_oracle_srv_awg20`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B -> **PASS**
5. `oracle_cli_sb_srv_awg31`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B, `PCAP_OK total_udp=665 min_len=4 max_len=53280 i1=True i5=True std_wg_plain=False` -> **PASS**
6. `sb_cli_oracle_srv_awg31`: `TCP_OK` 512 KiB, `UDP_OK` 32x900B, `PCAP_OK total_udp=598 min_len=4 max_len=64800 i1=True i5=True std_wg_plain=False` -> **PASS**
