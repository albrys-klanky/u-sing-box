# `u-sing-box` — AmneziaWG 3.1 (`"type": "awg"`) Implementation Report

## 1. Upstream Versions & Commits

| Component | Repository / Module | Version / Tag | Exact Commit SHA |
|---|---|---|---|
| Base application | `SagerNet/sing-box` | `v1.14.9` | `45705f2fd5aaece9b64ee55802b5ec04e658c6a0` |
| WireGuard baseline engine (forked by `albrys-klanky/u-wireguard-go` & used directly by untouched `"wireguard"`) | `SagerNet/wireguard-go` | `v0.0.8-0.20261125120826-afd160a056dc` | `afd160a056dc45a17d04fad4c4647fa7144f00c5` |
| Official AWG protocol reference & automated CI interop oracle | `amnezia-vpn/amneziawg-go` | `v3.1.20261116` | `08fe3d33bbb116be09a6183d02609311b8b0c9e8` |
| Standalone AWG 3.1 engine fork | [`albrys-klanky/u-wireguard-go`](https://github.com/albrys-klanky/u-wireguard-go) (`github.com/albrys-klanky/u-wireguard-go`) | `v0.0.8-0.20261214183115-b2c61bab570d` | `b2c61bab570d1b1e8b76fe566998eec09d5a538f` |

**Supply-chain & licensing rules:**
- Zero unauthorized third-party `sing-box` forks were used or imported.
- Original `wireguard` (`transport/wireguard/` and `protocol/wireguard/`) was **not modified** and has no `go.mod` `replace` rule.
- Derivative builds use `u-sing-box` with version `1.14.9-u-sing-box` and GPLv3 fork notice in `README.md`.

---

## 2. File Inventory & Original `wireguard` Isolation

### Modified `sing-box` Files (minimal integration points)
- `go.mod` — added `require github.com/albrys-klanky/u-wireguard-go v0.0.8-0.20261214183115-b2c61bab570d` (zero `replace` directives on `github.com/sagernet/wireguard-go` or `github.com/albrys-klanky/u-wireguard-go`)
- `constant/proxy.go` — added `TypeAWG = "awg"` and `"AWG"` display name
- `include/registry.go` — registered `awg` endpoint options/builder hooks
- `README.md` — added GPLv3 fork identification notice

### Added `sing-box` Files (`with_awg` build-tagged)
- `option/awg.go`, `option/awg_test.go` — `AWGEndpointOptions`, `AWGPeer`, `AWGUint16Range`, `AWGUint32Range`, JSON Schema descriptors, round-trip, schema, and `FuzzAWGOptionJSON` fuzz tests
- `include/awg.go` (`//go:build with_awg`), `include/awg_stub.go` (`//go:build !with_awg`)
- `transport/awg/`: `endpoint.go`, `endpoint_options.go`, `endpoint_test.go`, `client_bind.go`, `device.go`, `device_stack.go`, `device_stack_gonet.go`, `device_stack_stub.go`, `device_system.go`, `device_system_stack.go`, `port.go`
- `protocol/awg/`: `endpoint.go`, `endpoint_test.go`
- External engine module [`albrys-klanky/u-wireguard-go`](https://github.com/albrys-klanky/u-wireguard-go/pull/5) — isolated MIT fork of `SagerNet/wireguard-go` (`27` modified upstream files: `+1412/-208`, plus `8` `device/awg_*.go` files and `README.md` covering AWG 1.0–3.1 wire logic, conditional `device/`-isolated WARP `reserved` support, crypto/no-leak tests, wire-effect & `TestCleanWGWireIdentity` tests, and fuzzers)
- Docs, CI & scripts: `DESIGN.md`, `REPORT.md`, `scripts/build-awg-linux-amd64.sh`, `scripts/e2e-awg-netns.sh`, `scripts/e2e-awg-interop.sh`, `scripts/e2e_awg_helper.py`, `.github/workflows/fuzz.yml`, `.github/workflows/u-sing-box-ci.yml`

### Isolation Proof
- `git diff v1.14.9 -- transport/wireguard protocol/wireguard` -> **empty (0 bytes)**
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" -deps ./protocol/wireguard` -> depends on `github.com/sagernet/wireguard-go`, **zero** `github.com/albrys-klanky/u-wireguard-go`
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg" -deps ./protocol/awg` -> depends on `github.com/albrys-klanky/u-wireguard-go`, **zero** `github.com/sagernet/wireguard-go`
- `go list -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS)" -deps ./cmd/sing-box` (`!with_awg`) -> **zero** `github.com/albrys-klanky/u-wireguard-go`

---

## 3. JSON Configuration Reference (`"type": "awg"`)

### Top-Level `AWGEndpointOptions`
Base `WireGuardEndpointOptions`-compatible fields:
- `type`: `"awg"` (requires `-tags with_awg`; builds without `with_awg` fail config load with `"AWG (AmneziaWG) is not included in this build, rebuild with -tags with_awg"`).
- `system`: `bool` (default `false` gVisor userspace stack; `true` creates a Linux kernel TUN interface `awg*` / `name`).
- `name`: `string` (interface name when `system: true`, defaults to auto-assigned `awg*`).
- `mtu`: `uint32` (default `1408` when `s4 == 0`, else `max(1280, 1408 - s4)`).
- `address`: `[]netip.Prefix` (tunnel interface IPv4/IPv6 CIDRs).
- `private_key`: `string` (required, 32-byte base64 WireGuard private key).
- `listen_port`: `uint16` (optional UDP listen port; invalid together with non-empty `detour`).
- `peers`: `[]AWGPeer`.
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

### Peer `AWGPeer` Fields
- `address` (`string`, IP or domain), `port` (`uint16`) — optional in server mode (enables NAT & dynamic roaming peers).
- `public_key` (`string`, required 32-byte base64), `pre_shared_key` (`string`, optional 32-byte base64), `allowed_ips` (`[]netip.Prefix`, required).
- `persistent_keepalive_interval` (`AWGUint16Range`, integer or `"min-max"` range in seconds).
- `reserved` (`[]uint8`, optional 3-byte WARP client ID). Handled conditionally **only inside `device/`** when non-zero; never mutates `I1..I5` or `Jc` junk packets. Compatible with `jc/jmin/jmax`, `i1..i5`, `content_padding_addition`, `disable_cookies`, and timers; **mutually exclusive** (rejected at load time) with `s1..s4 > 0`, custom `h1..h4`, `header_protection_key`, and `random_trailers`.

### MTU Recommendations (Linux x64 VPS, Physical / veth MTU 1500)
- **Single-hop AWG:** Omit `mtu` to use the automatic default `max(1280, 1408 - s4)` (for example, `s4=16` yields `mtu=1392`; plain WG / `s4=0` yields `mtu=1408`). Leaves ample room for IP(20/40) + UDP(8) + `S4` + WG transport header(16) + AEAD tag(16) + random content padding/trailers within MTU 1500.
- **Nested AWG-in-AWG (`detour` or VPS cascade over MTU 1500):** Set outer tunnel `mtu: 1380` (with `s4 <= 24`) and inner tunnel `mtu: 1280` (verified in E2E Group 4 and Interop Scenarios 3–4 over strict MTU 1500 links with zero PMTUD blackhole).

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
      "type": "awg",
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
      "type": "awg",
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
      "type": "awg",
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
      "type": "awg",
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
      "type": "awg",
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
      "type": "awg",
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

- **Reproducible build script:** `./scripts/build-awg-linux-amd64.sh` (`CGO_ENABLED=0 GOOS=linux GOARCH=amd64`, `-tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS),with_awg"`, `-ldflags "-X 'github.com/sagernet/sing-box/constant.Version=1.14.9-u-sing-box' $(cat release/LDFLAGS)"`)
- **Reproducible E2E matrix script:** `sudo ./scripts/e2e-awg-netns.sh`
- **Reproducible Interop oracle script:** `sudo ./scripts/e2e-awg-interop.sh` (runs in CI alongside `e2e-awg-netns.sh` against pinned `amnezia-vpn/amneziawg-go` `v3.1.20261116` / `08fe3d33bbb116be09a6183d02609311b8b0c9e8`)
- **Scheduled continuous fuzzing:** `.github/workflows/fuzz.yml` in `u-sing-box` (`FuzzValidateCPSSyntax`, `FuzzAWGOptionJSON`) and `.github/workflows/fuzz.yml` in `albrys-klanky/u-wireguard-go` (`FuzzAWGParseCPS`, `FuzzAWGParseUintRange`, `FuzzAWGReceiveAndDemux`) running daily at `cron: '17 3 * * *'` + `workflow_dispatch`

### Gate 1 — External Fork Engine (`albrys-klanky/u-wireguard-go` @ `b2c61bab`)
- `go vet ./...`, cross-OS builds/vet (`windows/amd64`, `darwin/amd64`, `darwin/arm64`, `linux/arm64`, `freebsd/amd64`), and `go test -race -count=1 ./...` -> **PASS** (`device` 17.339s), including:
  - Cryptographic & safety suite (`device/awg_crypto_test.go`): plaintext/key zero-leakage across Plain/AWG1.0/AWG2.0/AWG3.1/WARP, AEAD tamper/nonce/tag + anti-replay rejection, buffer-reuse tail cleanliness, and 14-profile reliability matrix.
  - Wire-effect, endpoint/timer regression & clean-identity verification (`device/awg_wire_test.go`, `device/awg_unit_test.go`): direct observation of `Jc`/`Jmin`/`Jmax`, `I1..I5`, HPK XOR masking + `S1..S4`/`H1..H4`, `ContentPaddingAddition` + `RandomTrailers`, custom timers (`rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`), `persistent_keepalive_interval`, `DisableCookies`, `TestCleanWGWireIdentity`, value-equal endpoint `udpWindow` preservation (`TestPeerUDPWindowPersistsAcrossDistinctEndpointPointers`), timer range validation & per-keypair latching (`TestAWGTimerRangeValidation`, `TestKeypairLatchesRangedLifetimes`), and lock-free `awgWireConfig` swap safety (`TestAWGLiveConfigAtomicSwapNoTornHPK`).
  - Fuzzing (`device/awg_fuzz_test.go`, `-fuzztime=5s` each): `FuzzAWGParseCPS` (`66,363` execs), `FuzzAWGParseUintRange` (`40,556` execs), and `FuzzAWGReceiveAndDemux` (`81,014` execs) -> **PASS**.

### Gate 2 — `sing-box` Integration
- `go vet -tags "with_gvisor,with_awg" ./option/... ./transport/awg/... ./protocol/awg/... ./include/...` -> **PASS**
- `go test -race -count=1 -tags "with_gvisor,with_awg" -ldflags "$(cat release/LDFLAGS)" ./option/... ./transport/awg/... ./protocol/awg/...` -> **PASS** (`option` 1.060s, `transport/awg` 1.034s, `protocol/awg` 1.067s)
- `!with_awg` negative check: non-AWG build (`check`) exits non-zero with `AWG (AmneziaWG) is not included in this build, rebuild with -tags with_awg` -> **PASS**
- Minimal build (`-tags "with_gvisor,with_awg"`), `u-sing-box version`, and `u-sing-box schema` -> **PASS**

### Gate 3A — Local `ip netns` E2E Matrix (MTU 1500, All 6 Groups Passed)
1. **Group 1 (`awg31` + HPK/trailer `tcpdump` proof, `awg20`, `awg10`, `disparate` `S1..S4`/wide `H1..H4`, `warp_reserved` + target domain resolution):** `TCP_OK` (262144B + 65536B via `echo.awg.test`), `UDP_OK` (32x900B), `PCAP_OK total_udp=526 min_len=4 max_len=1412 i1=True i5=True std_wg_plain=False init_hpk=1 resp_hpk=1 cookie_hpk=0 transport_hpk=515 distinct_h4=501 trailer_observed=True` -> **PASS**
2. **Group 2 (Original `"wireguard"` regression in same binary):** `TCP_OK` 262144B, `UDP_OK` 32x900B -> **PASS**
3. **Group 3 (Multi-peer server `system=false` & `system=true` kernel `awg` TUN + roaming `10.200.1.2 -> 10.200.1.99` + rogue peer isolation + `route.rules`):** verified `awg*` interface creation, kernel TUN delivery (`10.201.0.1`), NAT roaming TCP/UDP, and cryptographic source-IP drop -> **PASS**
4. **Group 4 (Nested AWG-in-AWG `detour` both `inner_first` and `outer_first` orderings with domain peer + VPS `awg-in -> route -> awg-out` cascade):** 5 MiB TCP (`5242880` bytes) + `200x1100B` UDP over MTU 1500 -> **PASS**
5. **Group 5 (`-race` binary E2E + SIGINT/SIGTERM clean exit + link-flap/IP-change recovery):** zero `WARNING: DATA RACE`, clean shutdowns, full recovery after `veth-cli` down/up + IP change -> **PASS**
6. **Group 6 (Clean WG wire-identity & alternating throughput parity, `mtu: 1408`):** `compare-pcaps` confirmed identical wire packet sizes (`ref_init=[148] ours_init=[148] ref_resp=[92] ours_resp=[92] data=[128, 192, 368, 768, 1168]`); 4 MiB warm-up + 5 alternating paired 32 MiB rounds yielded `wg_mib_s=23.46 awg_plain_mib_s=22.96 ratio=0.9787 paired_median_ratio=0.9787` (and `ratio=1.0045` / `paired_median_ratio=0.9990` in CI run `49132831365`) -> **PASS**

### Gate 3B — Automated Interop & Reference Equivalence vs Official `amnezia-vpn/amneziawg-go` (`v3.1.20261116`, `08fe3d33bbb116be09a6183d02609311b8b0c9e8`)
All 6 scenarios across UAPI `/var/run/amneziawg/<iface>.sock` passed over strict MTU 1500 `veth` links:
1. **Scenario 1 (`u-sing-box` `awg` server ↔ `amneziawg-go` client):** AWG 3.1 (`TCP_OK` 262144B, `UDP_OK` 32x900B, `PCAP_OK total_udp=386 min_len=4 max_len=64260 i1=True i5=True std_wg_plain=False init_hpk=1 resp_hpk=1 cookie_hpk=0 transport_hpk=375 distinct_h4=365 trailer_observed=True`) and AWG 2.0 (`TCP_OK` 262144B, `UDP_OK` 32x900B) -> **PASS**
2. **Scenario 2 (`amneziawg-go` server ↔ `u-sing-box` `awg` client):** AWG 3.1 (`TCP_OK` 262144B, `UDP_OK` 32x900B, `PCAP_OK total_udp=263 min_len=4 max_len=28560 i1=True i5=True std_wg_plain=False init_hpk=1 resp_hpk=1 cookie_hpk=0 transport_hpk=252 distinct_h4=250 trailer_observed=True`) and AWG 2.0 (`TCP_OK` 262144B, `UDP_OK` 32x900B) -> **PASS**
3. **Scenario 3 (`u-sing-box` nested `awg` servers ↔ `amneziawg-go` nested client `awgoout`/`awgoin`, AWG 3.1):** `TCP_OK` 2097152B (2 MiB) + `UDP_OK` 50x1000B -> **PASS**
4. **Scenario 4 (`amneziawg-go` nested servers `awgoout`/`awgoin` ↔ `u-sing-box` nested `detour` client, AWG 3.1):** `TCP_OK` 2097152B (2 MiB) + `UDP_OK` 50x1000B -> **PASS**
5. **Scenario 5 (Reference wire-traffic equivalence across 6 profiles via `compare-pcaps`):** identical Init/Resp/CPS/Junk/Transport wire lengths & headers for `plain_wg` (`[148]/[92]/[128, 192, 368, 768, 1168]`), `awg10` (`[172]/[128]/[128, 192, 368, 768, 1168]`), `awg15_cps` (`I1..I5`, `[168]/[120]/[128, 192, 368, 768, 1168]`), `awg20_ranges` (`[170]/[122]/[144, 208, 384, 784, 1184]`, `distinct_h4=(49,50)`), `awg31_hpk_cpa` (`[176]/[124]/[176, 240, 412, 780, 1180]`, `distinct_h4=(50,50)`), and matching HPK/RandomTrailers spread in `awg31_full_rt` (`ref=31` / `ours=32` distinct sizes, `distinct_h4=(50,50)`) -> **PASS**
6. **Scenario 6 (Reference kernel-TUN TCP throughput parity, 5 alternating 32 MiB rounds):** `plain_wg` (`amneziawg_go_mib_s=76.34`, `u_sing_box_mib_s=80.66`, `ratio=1.0566`, `paired_median_ratio=1.0631`) and `awg31_hpk_cpa` (`amneziawg_go_mib_s=68.70`, `u_sing_box_mib_s=75.22`, `ratio=1.0949`, `paired_median_ratio=1.1059`) -> **PASS**

### Gate 4 — Vulnerability Scan (`govulncheck` on Go 1.26.12)
- `albrys-klanky/u-wireguard-go` (`govulncheck ./...`): **0** affecting vulnerabilities (**PASS**)
- Root AWG packages (`govulncheck -tags "with_gvisor,with_awg" ./option/... ./transport/awg/... ./protocol/awg/...`): **0** affecting vulnerabilities (**PASS**)
