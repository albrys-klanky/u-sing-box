# Technical Design: Native AmneziaWG 3.1 Support in `sing-box` (`v1.14.9`)

## 1. Upstream Pins & Supply-Chain Boundaries

- **Base Fork Upstream (`sing-box`):**
  - Repository: `https://github.com/SagerNet/sing-box`
  - Tag: `v1.14.9`
  - Commit SHA: `45705f2fd5aaece9b64ee55802b5ec04e658c6a0`
- **WireGuard Engine Upstream (`SagerNet/wireguard-go`):**
  - Repository: `https://github.com/SagerNet/wireguard-go`
  - Module version in `sing-box v1.14.9` `go.mod`: `v0.0.8-0.20261125120826-afd160a056dc`
  - Commit SHA: `afd160a056dc45a17d04fad4c4647fa7144f00c5`
- **Engine Provenance & Protocol Implementation:**
  - The engine under `./third_party/wireguard-awg` (`module github.com/local/wireguard-awg`) is a modified fork of `SagerNet/wireguard-go @ afd160a056dc`, extended with an independent (clean-room) implementation of the AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 protocol written from the public AmneziaWG documentation (`https://docs.amnezia.org/documentation/amnezia-wg/`) without copying `amneziawg-go` source code.
  - Zero third-party forks are copied or imported.
  - Only in Stage 3B (post-debug verification) is `amnezia-vpn/amneziawg-go` (`v3.1.20261116`) compiled in `/tmp/awg-oracle` as an external black-box interop test binary and subsequently deleted.

### Isolation & Licensing Guarantees

- `go.mod` **never** uses `replace github.com/sagernet/wireguard-go => ...`.
- `transport/wireguard/` and `protocol/wireguard/` remain **byte-for-byte untouched** (`git diff transport/wireguard protocol/wireguard` is empty) and continue importing `github.com/sagernet/wireguard-go`.
- The new endpoint (`"type": "amneziawg"`) lives in isolated packages (`constant/`, `option/`, `transport/amneziawg/`, `protocol/amneziawg/`, `include/`) guarded by `-tags with_awg` (with an explicit `!with_awg` error stub).
- To respect `sing-box`'s GPLv3 license and upstream naming restriction, the build script outputs a distinctly named binary (`sing-box-awg`) with a fork-tagged `constant.Version` (`1.14.9-awg3.1-fork`).

---

## 2. AmneziaWG 3.1 Protocol Specification

### 2.1 Parameters & UAPI Mapping

| JSON Option | UAPI Key | Type / Syntax | Scope | Description |
|---|---|---|---|---|
| `jc` | `jc` | `uint16` | Device (Client/Local) | Number of random junk UDP packets sent before each handshake initiation |
| `jmin` | `jmin` | `uint16` | Device (Client/Local) | Minimum junk packet byte length (`jmin <= jmax`) |
| `jmax` | `jmax` | `uint16` | Device (Client/Local) | Maximum junk packet byte length |
| `s1` | `s1` | `uint16` | Device (**Must Match**) | Random prefix bytes prepended to Handshake Initiation (148 bytes) |
| `s2` | `s2` | `uint16` | Device (**Must Match**) | Random prefix bytes prepended to Handshake Response (92 bytes) |
| `s3` | `s3` | `uint16` | Device (**Must Match**) | Random prefix bytes prepended to Cookie Reply (64 bytes) |
| `s4` | `s4` | `uint16` | Device (**Must Match**) | Random prefix bytes prepended to Transport Data (>= 32 bytes) |
| `h1` | `h1` | `range<uint32>` (`a` or `a-b`) | Device (**Must Match**) | Custom uint32 message type range for Handshake Initiation (default `1`) |
| `h2` | `h2` | `range<uint32>` (`a` or `a-b`) | Device (**Must Match**) | Custom uint32 message type range for Handshake Response (default `2`) |
| `h3` | `h3` | `range<uint32>` (`a` or `a-b`) | Device (**Must Match**) | Custom uint32 message type range for Cookie Reply (default `3`) |
| `h4` | `h4` | `range<uint32>` (`a` or `a-b`) | Device (**Must Match**) | Custom uint32 message type range for Transport Data (default `4`) |
| `i1`..`i5` | `i1`..`i5` | CPS tag string | Device (Client/Local) | Ordered custom protocol signature packets sent prior to `Jc` junk train |
| `header_protection_key` | `header_protection_key` | base64 (JSON) / 64-hex (UAPI) | Device (**Must Match**) | 32-byte ChaCha20 key protecting service headers (`S1..S4 >= 12` required) |
| `content_padding_addition` | `content_padding_addition` | `range<uint16>` | Device (Local) | Random zero-padding bytes added to transport plaintext within UDP window |
| `random_trailers` | `random_trailers` | `bool` | Device (**Both Sides**) | Appends random bytes to handshake packets & zeroes to transport plaintext within UDP window |
| `disable_cookies` | `disable_cookies` | `bool` | Device (Local) | Disables under-load MAC2 / Cookie Reply sending (incoming cookies still accepted) |
| `rekey_after_time` | `rekey_after_time` | `range<uint16>` (sec) | Device (Local) | Custom rekey interval (`0`/`(off)` -> WG default `120s`) |
| `rekey_timeout` | `rekey_timeout` | `range<uint16>` (sec) | Device (Local) | Custom handshake retry interval (`0` -> WG default `5s`) |
| `reject_after_time` | `reject_after_time` | `range<uint16>` (sec) | Device (Local) | Custom session hard expiry (`0` -> WG default `180s`) |
| `keepalive_timeout` | `keepalive_timeout` | `range<uint16>` (sec) | Device (Local) | Custom passive keepalive timeout (`0` -> WG default `10s`) |
| `max_handshake_attempts` | `max_handshake_attempts` | `range<uint16>` | Device (Local) | Custom max handshake attempts (`0` -> WG default `18`) |
| `peers[].persistent_keepalive_interval` | `persistent_keepalive_interval` | `range<uint16>` (sec) | Peer (Local) | Accepts integer (`25`) or range string (`"22-30"`, `"(off)"`) |
| `peers[].reserved` | `reserved` | `[3]uint8` (JSON) / 6-hex (UAPI) | Peer (WARP Compat) | Only allowed when AWG header/prefix/HPK/trailer mutation is inactive |

Only explicitly configured (non-default/set) options are emitted into `IpcSet`, ensuring backward compatibility across plain WireGuard, AWG 1.0, AWG 1.5, AWG 2.0, AWG 3.0, and AWG 3.1 peers.

### 2.2 Validation Rules

1. `jmin <= jmax` (and if `jc > 0`, `jmax > 0`).
2. `H1`, `H2`, `H3`, `H4` ranges must have `min <= max` (with `0` invalid unless rejected or mapped; explicitly `min > 0` for headers) and must be **pairwise non-overlapping**.
3. If `HeaderProtectionKey` is non-zero:
   - Must decode from standard base64 to exactly 32 non-zero bytes.
   - `S1 >= 12`, `S2 >= 12`, `S3 >= 12`, `S4 >= 12` (first 12 bytes of `Sx` serve as the ChaCha20 nonce).
4. `I1`–`I5` CPS grammar: sequence of one or more `<...>` tags with no stray characters outside `<...>`:
   - `<b 0xHEX>` (case-insensitive `0x`, even number of hex digits, >= 1 byte)
   - `<t>` (4-byte big-endian Unix timestamp `uint32`)
   - `<r N>` (`1 <= N <= 1000` crypto random bytes)
   - `<rc N>` (`1 <= N <= 1000` random ASCII `[A-Za-z]`)
   - `<rd N>` (`1 <= N <= 1000` random ASCII `[0-9]`)
5. Range fields (`uint16` / `uint32`): `min <= max`; `"(off)"` or `"0"` resets to disabled (`{0, 0}`).
6. `peers[].reserved` (if non-zero 3 bytes): forbidden if `S1..S4 > 0`, any `H1..H4` differs from `1/2/3/4`, `HeaderProtectionKey` is set, or `RandomTrailers == true` (incompatible on bytes `[1:4]`).
7. `detour != ""` and `listen_port != 0` are mutually exclusive (matching `wireguard` endpoint behavior).

### 2.3 Wire Format & Cryptographic Details

- **Handshake & Transport Message Construction:**
  1. `I1..I5` (in order, skipping unset slots) + `Jc` random junk datagrams (`[Jmin, Jmax]` bytes) are sent ahead of the Handshake Initiation packet in the send batch.
  2. WireGuard message `Type` (`uint32` little-endian at offset `0..4` of the inner WG message) is sampled uniformly from `H1` / `H2` / `H3` / `H4`.
  3. Random prefix `crypt` of length `Sx` (`S1` init, `S2` resp, `S3` cookie, `S4` transport) is filled with `crypto/rand`.
  4. **Header Protection (when `HeaderProtectionKey` is set):**
     - `cip, err := chacha20.NewUnauthenticatedCipher(key[:], crypt[:12])`
     - XOR keystream over the WireGuard portion after `Sx`:
       - Handshake Init: `148` bytes (`packet[0:148]`) — applied **after** `cookieGenerator.AddMacs(packet)`!
       - Handshake Response: `92` bytes (`packet[0:92]`) — applied **after** `cookieGenerator.AddMacs(packet)`!
       - Cookie Reply: `64` bytes (`packet[0:64]`)
       - Transport Data: `16` bytes (`packet[0:16]`: `Type`, `Receiver`, `Counter`) — ciphertext + Poly1305 tag stay untouched.
  5. **Content Padding & Random Trailers:**
     - Maintain `peer.udpWindow` (initialized to `DefaultUdpWindow = 500`, monotonically raised up to observed outbound packet size `S4 + MinMessageSize + len(plaintext)`).
     - For **Transport packets** during encryption:
       - If `ContentPaddingAddition` is configured (`!IsZero()`): pick random `add` in `[Min, Max]`, clamp to `min(udpWindow - packetSize, maxAllowedInBuffer)`. Takes priority over `RandomTrailers` for transport packets.
       - Else if `RandomTrailers` is enabled: pick random `add` in `[0, max(0, udpWindow - packetSize))`, clamped to available buffer space.
       - Else: standard WireGuard `calculatePaddingSize(len(plaintext), mtu)`.
       - Append `paddingSize` zero bytes to plaintext **before** AEAD `Seal` (so the inner IP packet length header lets the receiver strip trailing zeroes automatically after decryption).
     - For **Handshake packets** (`Init`, `Response`, `Cookie`):
       - If `RandomTrailers` is enabled: compute `trailerLen` in `[0, max(0, window - (Sx + msgSize)))` (`peer.udpWindow` for Init/Response, `DefaultUdpWindow` for Cookie) and append `trailerLen` random bytes **after** `Sx + msgSize` (outside the authenticated/MAC'd message and outside HPK XOR).
  6. **Receive Classification (`DeterminePacketTypeAndPadding`):**
     - Read first 4 bytes of ChaCha20 keystream using `packet[:12]` (`typeHash`) when HPK is active (requires `len(packet) >= 12` when HPK is active).
     - Test candidate message types by checking length and XOR'd header bytes at `[S_i : S_i+4]` against `H1..H4`:
       - Init: `len == S1+148` (or `len > S1+148` when `RandomTrailers` is true)
       - Response: `len == S2+92` (or `len > S2+92` when `RandomTrailers` is true)
       - Cookie: `len == S3+64` (or `len > S3+64` when `RandomTrailers` is true)
       - Transport: `len >= S4+32`
     - **Disambiguation fix for `RandomTrailers=true` + `S_i != S4`:** If a packet matches an extended-length handshake branch (`len > S_i + fixedSize`) AND also satisfies Transport length (`len >= S4 + 32`) + `H4` (with valid receiver index lookup in `device.indexTable`), prioritize Transport so wide `H1–H3` ranges never cause silent transport drops.
     - Slice `packet = packet[padding:]`, truncate handshake packets to fixed `msgSize`, XOR remainder of protected header (`packet[4:msgSize]` for handshake, `packet[4:16]` for transport) with `cip`, then verify `MAC1` / `ConsumeMessage*` / AEAD `Open`.

### 2.4 WARP `reserved` Isolation

- Unconditional `clear(buf[1:4])` and `copy(buf[offset+1:offset+4], reserved)` are **removed** from `conn/bind_std.go` and `transport/amneziawg/client_bind.go`.
- `reserved` handling is gated by `peer.hasReserved` / `device.hasReserved` inside `device/`:
  - Outbound: stamps `peer.reserved[:]` at `[1:4]` of WG messages **after** `AddMacs` / `Seal`, never touching `I1–I5` or `Jc` junk packets.
  - Inbound: clears `packet[1:4]` **only** when `device.hasReserved.Load()` is true (which validation guarantees implies plain WG headers/prefixes).

### 2.5 JSON Configuration Schema (`option/amneziawg.go`)

```go
type AmneziaWGEndpointOptions struct {
	// Base WireGuard-compatible fields
	System       bool                             `json:"system,omitempty"`
	Name         string                           `json:"name,omitempty"`
	MTU          uint32                           `json:"mtu,omitempty"`
	Address      badoption.Listable[netip.Prefix] `json:"address"`
	PrivateKey   string                           `json:"private_key"`
	ListenPort   uint16                           `json:"listen_port,omitempty"`
	Peers        []AmneziaWGPeer                  `json:"peers,omitempty"`
	UDPTimeout   badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPMapping   UDPNATBehavior                   `json:"udp_mapping,omitempty"`
	UDPFiltering UDPNATBehavior                   `json:"udp_filtering,omitempty"`
	UDPNATMax    uint32                           `json:"udp_nat_max,omitempty"`
	Workers      int                              `json:"workers,omitempty"`
	DialerOptions

	// AmneziaWG 1.0 / 1.5 / 2.0 / 3.0 / 3.1 top-level fields
	Jc                     uint16          `json:"jc,omitempty"`
	Jmin                   uint16          `json:"jmin,omitempty"`
	Jmax                   uint16          `json:"jmax,omitempty"`
	S1                     uint16          `json:"s1,omitempty"`
	S2                     uint16          `json:"s2,omitempty"`
	S3                     uint16          `json:"s3,omitempty"`
	S4                     uint16          `json:"s4,omitempty"`
	H1                     *AWGUint32Range `json:"h1,omitempty"`
	H2                     *AWGUint32Range `json:"h2,omitempty"`
	H3                     *AWGUint32Range `json:"h3,omitempty"`
	H4                     *AWGUint32Range `json:"h4,omitempty"`
	I1                     string          `json:"i1,omitempty"`
	I2                     string          `json:"i2,omitempty"`
	I3                     string          `json:"i3,omitempty"`
	I4                     string          `json:"i4,omitempty"`
	I5                     string          `json:"i5,omitempty"`
	HeaderProtectionKey    string          `json:"header_protection_key,omitempty"`
	ContentPaddingAddition *AWGUint16Range `json:"content_padding_addition,omitempty"`
	RekeyAfterTime         *AWGUint16Range `json:"rekey_after_time,omitempty"`
	RekeyTimeout           *AWGUint16Range `json:"rekey_timeout,omitempty"`
	RejectAfterTime        *AWGUint16Range `json:"reject_after_time,omitempty"`
	KeepaliveTimeout       *AWGUint16Range `json:"keepalive_timeout,omitempty"`
	MaxHandshakeAttempts   *AWGUint16Range `json:"max_handshake_attempts,omitempty"`
	RandomTrailers         bool            `json:"random_trailers,omitempty"`
	DisableCookies         bool            `json:"disable_cookies,omitempty"`
}

type AmneziaWGPeer struct {
	Address                     string                           `json:"address,omitempty"`
	Port                        uint16                           `json:"port,omitempty"`
	PublicKey                   string                           `json:"public_key,omitempty"`
	PreSharedKey                string                           `json:"pre_shared_key,omitempty"`
	AllowedIPs                  badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	PersistentKeepaliveInterval *AWGUint16Range                  `json:"persistent_keepalive_interval,omitempty"`
	Reserved                    []uint8                          `json:"reserved,omitempty"`
}
```

`AWGUint16Range` and `AWGUint32Range` accept JSON integer (`25`), string (`"25"`, `"22-30"`, `"(off)"`), and implement `schema.Describer` so `sing-box schema` validates cleanly.

---

## 3. Buffer Geometry & SagerNet API Integration

### 3.1 Outbound Buffer Layout

Every buffer passed to `conn.Bind.Send(bufs, endpoint, MessageEncapsulatingTransportSize)` MUST reserve `MessageEncapsulatingTransportSize` (8 bytes) at the front:

```text
Handshake / I1-I5 / Junk:
[ 8B encap headroom | Sx (0..N) random nonce/prefix | WG Message (148/92/64) or CPS/Junk | Trailer (0..M) ]
^                   ^
buf[0]              offset = MessageEncapsulatingTransportSize (8)

Transport Data (pre-encryption in QueueOutboundElement):
[ 8B encap | S4 (0..N) | 16B WG Transport Header | Plaintext IP packet | Padding room | 16B Poly1305 Tag ]
^                                                ^
buf[0]                                           offset = 8 + S4 + 16

Transport Data (post-encryption in RoutineEncryption):
elem.packet = buf[0 : 8 + S4 + 16 + len(plaintext) + paddingSize + 16]
conn.Bind.Send sends elem.packet[8:] -> [ S4 | 16B header (optionally HPK-XOR'd) | AEAD ciphertext+tag ]
```

- `InputPacket` & `InputPackets` calculate:
  `allocLength := MessageEncapsulatingTransportSize + int(s4) + MessageTransportHeaderSize + totalLength + maxExtraPad + chacha20poly1305.Overhead`
  where `maxExtraPad` covers `PaddingMultiple`, `ContentPaddingAddition.Max`, or `RandomTrailers` window headroom (clamped so `allocLength <= MaxMessageSize`).
- `NewOutboundElement` allocates `MaxMessageSize` when `S4 > 0` or `ContentPaddingAddition`/`RandomTrailers` is enabled (or exact `allocLength` for `InputPacket`/`InputPackets`).
- `RoutineEncryption` caps `paddingSize` to available trailing capacity in `elem.buffer` minus `poly1305.TagSize` and writes zero-padding **in-place** inside `elem.buffer` (never detaching via `slices.Grow`).
- `QueueOutboundElement` stores `padding uint32` and `isKeepalive bool` so keepalives padded by `S4`/`ContentPaddingAddition`/`RandomTrailers` do not trigger false `timersDataSent()`.

### 3.2 Inbound Buffer Layout & `tun.Port` Headroom

In `RoutineReceiveIncoming`:
- Packets are read into `[MaxMessageSize]byte` buffers starting at index `0`.
- `padding` bytes (`S4`) precede the 16-byte WG transport header, so ciphertext begins at `padding + MessageTransportOffsetContent` (`padding + 16`).
- `RoutineDecryption` decrypts in-place into `content[:0]` (`buf[padding+16:]`).
- `RoutineSequentialReceiver` appends `elem.buffer[int(elem.padding) : int(elem.padding)+MessageTransportOffsetContent+len(elem.packet)]` and calls `device.tun.device.Write(scratch, MessageTransportOffsetContent)`.
- Thus `scratch[i]` ALWAYS has **16 writable bytes (`MessageTransportOffsetContent`) directly preceding `scratch[i][offset:]`**, preserving full compatibility with `sing-box`'s `returnDeviceWrapper` (`transport/amneziawg/port.go`) and `systemDevice` (`tun.PacketOffset`).

---

## 4. MTU & Nested (`detour` / Cascade) Design

### 4.1 Wire Overhead & Default MTU

- IPv4 + UDP + WireGuard Transport overhead = `20 + 8 + 16 + 16 = 60` bytes (IPv6: `40 + 8 + 16 + 16 = 80` bytes).
- AmneziaWG adds `S4` prefix bytes (and optional `ContentPaddingAddition` / `RandomTrailers` capped to `peer.udpWindow`, so max packet size never exceeds `MTU + 60 + S4` for large packets when `DefaultUdpWindow` is already exceeded, or `max(DefaultUdpWindow, MTU + 32 + S4)` + 28 IP/UDP).
- **Default MTU (`options.MTU == 0`):**
  - If `S4 == 0`: `1408` (matches `sing-box` `wireguard` default).
  - If `S4 > 0`: `max(1280, 1408 - uint32(S4))` (ensuring `1408 - S4` leaves the same outer budget over 1500 Ethernet MTU while never dropping below IPv6 minimum `1280`).
- **Recommended MTU over 1500-byte outer links:**
  - Single-hop AWG 3.1 (`S4 <= 32`): `1280`–`1380` (default `1408 - S4` fits within 1500 for IPv4 `S4 <= 32` and IPv6 `S4 <= 12`).
  - Double-nested AWG-in-AWG (`awg-inner` over `awg-outer`):
    - Outer tunnel (`awg-outer`) MTU: `1380` (with `S4_out <= 32`, outer UDP packet <= `1380 + 60 + 32 = 1472 <= 1500`).
    - Inner tunnel (`awg-inner`) MTU: `1280` (with `S4_in <= 32`, inner AWG UDP packet <= `1280 + 60 + 32 = 1372 <= 1380`).
    - Ensure `Jmax` on both layers stays `< outer_mtu - 28` (e.g. `<= 1200`) to avoid IP fragmentation of junk packets.

### 4.2 `detour` Lifecycle & Peer Resolution

- `RemoteIsDomain` fix in `protocol/amneziawg/endpoint.go`: check `it.Address != "" && !M.ParseAddr(it.Address).IsValid()` so server peers without static `address` do not trigger DNS resolver initialization or warnings.
- `OutboundManager.Initialize` topologically sorts endpoints (`awg-outer` before `awg-inner`).
- `StartStateStart` starts `awg-outer` before `awg-inner`. When `!hasDomainPeer`, setting `w.started.Store(true)` during `StartStateStart` ensures `awg-outer` is immediately ready for `awg-inner` even if `awg-inner` appears before `awg-outer` in JSON. When `awg-outer` has a domain peer (resolved in `StartStatePostStart`), `ClientBind` cleanly retries (`1s` backoff) until `awg-outer` transitions to started, preventing startup races or DNS loops.

---

## 5. Upstream Rebase & Maintenance Checklist

Because `amneziawg` is intentionally isolated from upstream `wireguard` (so `git diff transport/wireguard protocol/wireguard` stays empty), future rebases onto newer upstream `SagerNet/sing-box` or `SagerNet/wireguard-go` releases should explicitly review and port relevant changes across these parallel component pairs:

- `option/wireguard.go` ↔ `option/amneziawg.go` (shared WireGuard endpoint/peer/TUN fields)
- `transport/wireguard/*` (10 files: `client_bind.go`, `device*.go`, `endpoint*.go`, `port.go`) ↔ `transport/amneziawg/*`
- `protocol/wireguard/endpoint.go` ↔ `protocol/amneziawg/endpoint.go` (adapter lifecycle, DNS routing, TUN setup)
- `include/wireguard*.go` ↔ `include/amneziawg*.go` (`with_wireguard` vs `with_awg` build-tag registration & stub)
- `SagerNet/wireguard-go` (pin in root `go.mod`) ↔ `third_party/wireguard-awg` (`conn/`, `device/`, `ipc/`, `tun/` 3-way merge)

