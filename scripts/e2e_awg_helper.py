#!/usr/bin/env python3
import argparse
import base64
import hashlib
import os
import socket
import struct
import sys
import threading
import time


def run_echo_server(bind_ip: str, tcp_port: int, udp_port: int):
    # TCP bidirectional echo server
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind((bind_ip, tcp_port))
    tcp_sock.listen(64)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind((bind_ip, udp_port))

    def handle_tcp(conn: socket.socket):
        try:
            while True:
                data = conn.recv(65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def accept_tcp():
        while True:
            try:
                conn, _ = tcp_sock.accept()
                t = threading.Thread(target=handle_tcp, args=(conn,), daemon=True)
                t.start()
            except OSError:
                break

    t_tcp = threading.Thread(target=accept_tcp, daemon=True)
    t_tcp.start()

    while True:
        try:
            data, addr = udp_sock.recvfrom(65535)
            udp_sock.sendto(data, addr)
        except OSError:
            break


def socks5_connect(socks_host: str, socks_port: int, dst_ip: str, dst_port: int, timeout: float, dst_host: str = "") -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((socks_host, socks_port))
    sock.sendall(b"\x05\x01\x00")
    resp = sock.recv(2)
    if resp != b"\x05\x00":
        raise RuntimeError(f"SOCKS5 auth failed: {resp!r}")
    if dst_host:
        host_b = dst_host.encode("utf-8")
        if len(host_b) > 255:
            raise ValueError(f"dst_host too long: {dst_host}")
        addr_part = b"\x03" + bytes([len(host_b)]) + host_b
    else:
        addr_part = b"\x01" + socket.inet_aton(dst_ip)
    req = b"\x05\x01\x00" + addr_part + struct.pack("!H", dst_port)
    sock.sendall(req)
    hdr = recv_exact(sock, 4)
    if hdr[1] != 0:
        raise RuntimeError(f"SOCKS5 connect failed code={hdr[1]}")
    atyp = hdr[3]
    if atyp == 1:
        recv_exact(sock, 4 + 2)
    elif atyp == 3:
        ln = recv_exact(sock, 1)[0]
        recv_exact(sock, ln + 2)
    elif atyp == 4:
        recv_exact(sock, 16 + 2)
    return sock


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _run_tcp_echo(args) -> tuple[int, float, str]:
    timeout = args.timeout
    target_host = args.dst_host or args.dst_ip
    if not target_host:
        raise ValueError("either --dst-ip or --dst-host is required")
    if args.socks:
        sh, sp = args.socks.rsplit(":", 1)
        sock = socks5_connect(sh, int(sp), args.dst_ip, args.dst_port, timeout, dst_host=args.dst_host)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        if args.src_ip:
            sock.bind((args.src_ip, 0))
        sock.connect((target_host, args.dst_port))

    payload = (os.urandom(min(args.bytes, 65536)) * ((args.bytes + 65535) // 65536))[: args.bytes]
    # Include deterministic unique nonce prefix so different transfers never look identical.
    prefix = os.urandom(16)
    payload = prefix + payload[16:] if len(payload) >= 16 else payload
    sent_hash = hashlib.sha256(payload).hexdigest()

    recv_hasher = hashlib.sha256()
    recv_err = []

    def reader():
        remaining = len(payload)
        try:
            while remaining > 0:
                chunk = sock.recv(min(65536, remaining))
                if not chunk:
                    raise EOFError(f"TCP echo EOF with {remaining} bytes left")
                recv_hasher.update(chunk)
                remaining -= len(chunk)
        except Exception as e:
            recv_err.append(e)

    t0 = time.monotonic()
    rt = threading.Thread(target=reader, daemon=True)
    rt.start()

    chunk_size = args.chunk
    off = 0
    while off < len(payload):
        end = min(off + chunk_size, len(payload))
        sock.sendall(payload[off:end])
        off = end

    rt.join(timeout=timeout)
    elapsed = time.monotonic() - t0
    try:
        sock.close()
    except OSError:
        pass
    if rt.is_alive():
        raise TimeoutError("timed out waiting for TCP echo completion")
    if recv_err:
        raise recv_err[0]
    got_hash = recv_hasher.hexdigest()
    if got_hash != sent_hash:
        raise AssertionError(f"TCP SHA-256 mismatch: sent={sent_hash} got={got_hash}")
    return len(payload), elapsed, sent_hash


def cmd_tcp_check(args):
    nbytes, _, sent_hash = _run_tcp_echo(args)
    print(f"TCP_OK bytes={nbytes} sha256={sent_hash[:16]}")


def cmd_bench_tcp(args):
    nbytes, elapsed, _ = _run_tcp_echo(args)
    elapsed = max(elapsed, 1e-6)
    mib_s = (nbytes / (1024.0 * 1024.0)) / elapsed
    print(f"BENCH_OK bytes={nbytes} sec={elapsed:.4f} mib_s={mib_s:.2f}")


def cmd_udp_check(args):
    timeout = args.timeout
    ctrl_sock = None
    relay_addr = None
    if args.socks:
        sh, sp = args.socks.rsplit(":", 1)
        ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ctrl_sock.settimeout(timeout)
        ctrl_sock.connect((sh, int(sp)))
        ctrl_sock.sendall(b"\x05\x01\x00")
        if ctrl_sock.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP auth failed")
        ctrl_sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = recv_exact(ctrl_sock, 4)
        if hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP associate failed code={hdr[1]}")
        atyp = hdr[3]
        if atyp == 1:
            bnd_ip = socket.inet_ntoa(recv_exact(ctrl_sock, 4))
        elif atyp == 4:
            bnd_ip = socket.inet_ntop(socket.AF_INET6, recv_exact(ctrl_sock, 16))
        else:
            ln = recv_exact(ctrl_sock, 1)[0]
            bnd_ip = recv_exact(ctrl_sock, ln).decode()
        bnd_port = struct.unpack("!H", recv_exact(ctrl_sock, 2))[0]
        if bnd_ip in ("0.0.0.0", "::"):
            bnd_ip = sh
        relay_addr = (bnd_ip, bnd_port)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(2.0)
    if args.src_ip:
        udp_sock.bind((args.src_ip, args.src_port))

    dst_ip_bytes = socket.inet_aton(args.dst_ip)
    dst_port_bytes = struct.pack("!H", args.dst_port)
    socks_hdr = b"\x00\x00\x00\x01" + dst_ip_bytes + dst_port_bytes

    received = 0
    for seq in range(args.count):
        body = struct.pack("!I", seq) + (os.urandom(max(1, args.size - 4)) if args.size > 4 else b"")
        body = body[: args.size]
        pkt = (socks_hdr + body) if relay_addr else body
        target = relay_addr if relay_addr else (args.dst_ip, args.dst_port)

        # Retry handshake transient drop once if first packet triggers WG handshake setup
        deadline = time.monotonic() + (timeout if seq == 0 else 3.0)
        ok = False
        while time.monotonic() < deadline:
            udp_sock.sendto(pkt, target)
            try:
                resp, _ = udp_sock.recvfrom(65535)
                if relay_addr:
                    if len(resp) < 10 or resp[3] != 1:
                        continue
                    resp_payload = resp[10:]
                else:
                    resp_payload = resp
                if resp_payload == body:
                    ok = True
                    break
            except socket.timeout:
                continue
        if not ok:
            raise TimeoutError(f"UDP echo timeout at seq {seq}/{args.count}")
        received += 1

    udp_sock.close()
    if ctrl_sock:
        ctrl_sock.close()
    print(f"UDP_OK count={received} size={args.size}")


def cmd_udp_probe(args):
    sizes = [int(x.strip()) for x in args.sizes.split(",") if x.strip()]
    if not sizes:
        raise ValueError("--sizes must contain at least one positive integer")
    timeout = args.timeout
    ctrl_sock = None
    relay_addr = None
    if args.socks:
        sh, sp = args.socks.rsplit(":", 1)
        ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ctrl_sock.settimeout(timeout)
        ctrl_sock.connect((sh, int(sp)))
        ctrl_sock.sendall(b"\x05\x01\x00")
        if ctrl_sock.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP auth failed")
        ctrl_sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = recv_exact(ctrl_sock, 4)
        if hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP associate failed code={hdr[1]}")
        atyp = hdr[3]
        if atyp == 1:
            bnd_ip = socket.inet_ntoa(recv_exact(ctrl_sock, 4))
        elif atyp == 4:
            bnd_ip = socket.inet_ntop(socket.AF_INET6, recv_exact(ctrl_sock, 16))
        else:
            ln = recv_exact(ctrl_sock, 1)[0]
            bnd_ip = recv_exact(ctrl_sock, ln).decode()
        bnd_port = struct.unpack("!H", recv_exact(ctrl_sock, 2))[0]
        if bnd_ip in ("0.0.0.0", "::"):
            bnd_ip = sh
        relay_addr = (bnd_ip, bnd_port)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.settimeout(1.5)
    if args.src_ip:
        udp_sock.bind((args.src_ip, args.src_port))

    dst_ip_bytes = socket.inet_aton(args.dst_ip)
    dst_port_bytes = struct.pack("!H", args.dst_port)
    socks_hdr = b"\x00\x00\x00\x01" + dst_ip_bytes + dst_port_bytes

    sent = 0
    for idx, sz in enumerate(sizes):
        for seq in range(args.count):
            tag = struct.pack("!II", idx, seq)
            fill = os.urandom(max(0, sz - len(tag)))
            body = (tag + fill)[:sz]
            pkt = (socks_hdr + body) if relay_addr else body
            target = relay_addr if relay_addr else (args.dst_ip, args.dst_port)

            deadline = time.monotonic() + (timeout if sent == 0 else 4.0)
            ok = False
            while time.monotonic() < deadline:
                udp_sock.sendto(pkt, target)
                try:
                    resp, _ = udp_sock.recvfrom(65535)
                    if relay_addr:
                        if len(resp) < 10 or resp[3] != 1:
                            continue
                        resp_payload = resp[10:]
                    else:
                        resp_payload = resp
                    if resp_payload == body:
                        ok = True
                        break
                except socket.timeout:
                    continue
            if not ok:
                raise TimeoutError(f"UDP probe echo timeout at size={sz} seq={seq}/{args.count}")
            sent += 1

    udp_sock.close()
    if ctrl_sock:
        ctrl_sock.close()
    print(f"UDP_PROBE_OK sent={sent}")


def _parse_h_range(spec: str) -> tuple[int, int] | None:
    if not spec:
        return None
    if "-" in spec:
        a, b = spec.split("-", 1)
        lo, hi = int(a), int(b)
    else:
        lo = hi = int(spec)
    if lo > hi:
        raise ValueError(f"invalid header range {spec!r}")
    return lo, hi


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(x: list[int], a: int, b: int, c: int, d: int) -> None:
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 expects 32-byte key and 12-byte nonce")
    state = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,
        *struct.unpack("<8I", key),
        counter & 0xFFFFFFFF,
        *struct.unpack("<3I", nonce),
    ]
    working = list(state)
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _read_wire_type(payload: bytes, pad: int, hpk_bytes: bytes | None) -> tuple[int, int]:
    raw_u32 = struct.unpack("<I", payload[pad : pad + 4])[0]
    if not hpk_bytes:
        return raw_u32, raw_u32
    # golang.org/x/crypto/chacha20.NewUnauthenticatedCipher starts at block counter 0.
    ks = _chacha20_block(hpk_bytes, 0, payload[:12])
    unmasked_u32 = struct.unpack("<I", bytes(payload[pad + i] ^ ks[i] for i in range(4)))[0]
    return raw_u32, unmasked_u32


def _parse_udp_pcap(pcap_path: str, port: int) -> list[tuple[int, int, bytes]]:
    with open(pcap_path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise AssertionError(f"pcap too small ({pcap_path}): {len(data)} bytes")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise AssertionError(f"unexpected pcap magic ({pcap_path}): {magic.hex()}")

    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype == 1:
        l2_len = 14
    elif linktype == 113:
        l2_len = 16
    else:
        raise AssertionError(f"unsupported pcap linktype ({pcap_path}): {linktype}")

    off = 24
    udp_payloads = []
    while off + 16 <= len(data):
        incl_len = struct.unpack(endian + "I", data[off + 8 : off + 12])[0]
        off += 16
        pkt = data[off : off + incl_len]
        off += incl_len
        if len(pkt) < l2_len + 20 + 8:
            continue
        ip = pkt[l2_len:]
        if (ip[0] >> 4) != 4:
            continue
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 17 or len(ip) < ihl + 8:
            continue
        sport, dport, ulen = struct.unpack("!HHH", ip[ihl : ihl + 6])
        if ulen < 8 or len(ip) < ihl + ulen:
            continue
        if port and (sport != port and dport != port):
            continue
        payload = ip[ihl + 8 : ihl + ulen]
        udp_payloads.append((sport, dport, payload))

    if not udp_payloads:
        raise AssertionError(f"no UDP packets captured in {pcap_path} for port {port}")
    return udp_payloads


def cmd_verify_pcap(args):
    udp_payloads = _parse_udp_pcap(args.pcap, args.port)

    hpk_bytes: bytes | None = None
    if args.hpk:
        hpk_bytes = base64.b64decode(args.hpk)
        if len(hpk_bytes) != 32:
            raise ValueError(f"--hpk must decode to 32 bytes, got {len(hpk_bytes)}")

    h1_r = _parse_h_range(args.h1)
    h2_r = _parse_h_range(args.h2)
    h3_r = _parse_h_range(args.h3)
    h4_r = _parse_h_range(args.h4)
    min_pad_for_hpk = 12 if hpk_bytes else 0

    i1_prefix = bytes.fromhex(args.i1_hex) if args.i1_hex else b""
    i5_exact = bytes.fromhex(args.i5_hex) if args.i5_hex else b""

    found_i1 = False
    found_i5 = False
    junk_before_handshake = 0
    handshake_seen = False

    init_hdr_count = 0
    resp_hdr_count = 0
    cookie_hdr_count = 0
    transport_hdr_count = 0
    distinct_h4: set[int] = set()
    trailer_observed = False

    for _, dport, payload in udp_payloads:
        is_cps_tag = False
        if i1_prefix and payload.startswith(i1_prefix):
            found_i1 = True
            is_cps_tag = True
        if i5_exact and payload == i5_exact:
            found_i5 = True
            is_cps_tag = True

        # Ensure zero un-obfuscated standard WireGuard wire packets appear.
        if len(payload) == 148 and len(payload) >= 4 and struct.unpack("<I", payload[:4])[0] == 1:
            raise AssertionError("observed standard un-obfuscated WG Initiation (148B type=1)")
        if len(payload) == 92 and len(payload) >= 4 and struct.unpack("<I", payload[:4])[0] == 2:
            raise AssertionError("observed standard un-obfuscated WG Response (92B type=2)")
        if len(payload) >= 32 and struct.unpack("<I", payload[:4])[0] == 4:
            raise AssertionError("observed standard un-obfuscated WG Transport header (type=4)")

        if dport == args.port:
            if not handshake_seen and args.jmin <= len(payload) <= args.jmax and not (i1_prefix and payload.startswith(i1_prefix)) and not (i5_exact and payload == i5_exact):
                junk_before_handshake += 1
            if args.min_init_len and len(payload) >= args.min_init_len:
                handshake_seen = True

        if not is_cps_tag:
            matched_kind = None
            if args.s1 >= min_pad_for_hpk and h1_r and len(payload) >= args.s1 + 148:
                raw_u, dec_u = _read_wire_type(payload, args.s1, hpk_bytes)
                if h1_r[0] <= dec_u <= h1_r[1]:
                    if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
                        raise AssertionError(f"Init header was not HPK-masked: raw={raw_u} dec={dec_u}")
                    init_hdr_count += 1
                    if len(payload) > args.s1 + 148:
                        trailer_observed = True
                    matched_kind = "init"
            if matched_kind is None and args.s2 >= min_pad_for_hpk and h2_r and len(payload) >= args.s2 + 92:
                raw_u, dec_u = _read_wire_type(payload, args.s2, hpk_bytes)
                if h2_r[0] <= dec_u <= h2_r[1]:
                    if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
                        raise AssertionError(f"Response header was not HPK-masked: raw={raw_u} dec={dec_u}")
                    resp_hdr_count += 1
                    if len(payload) > args.s2 + 92:
                        trailer_observed = True
                    matched_kind = "resp"
            if matched_kind is None and args.s3 >= min_pad_for_hpk and h3_r and len(payload) >= args.s3 + 64:
                raw_u, dec_u = _read_wire_type(payload, args.s3, hpk_bytes)
                if h3_r[0] <= dec_u <= h3_r[1]:
                    if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
                        raise AssertionError(f"Cookie header was not HPK-masked: raw={raw_u} dec={dec_u}")
                    cookie_hdr_count += 1
                    matched_kind = "cookie"
            if matched_kind is None and args.s4 >= min_pad_for_hpk and h4_r and len(payload) >= args.s4 + 32:
                raw_u, dec_u = _read_wire_type(payload, args.s4, hpk_bytes)
                if h4_r[0] <= dec_u <= h4_r[1]:
                    if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
                        raise AssertionError(f"Transport header was not HPK-masked: raw={raw_u} dec={dec_u}")
                    transport_hdr_count += 1
                    distinct_h4.add(dec_u)
                    matched_kind = "transport"

    if i1_prefix and not found_i1:
        raise AssertionError(f"I1 prefix {args.i1_hex} not observed in captured UDP payloads")
    if i5_exact and not found_i5:
        raise AssertionError(f"I5 exact payload {args.i5_hex} not observed in captured UDP payloads")
    if args.jc > 0 and junk_before_handshake < args.jc:
        total_junk_len = sum(
            1 for _, dp, p in udp_payloads
            if dp == args.port and args.jmin <= len(p) <= args.jmax
            and not (i1_prefix and p.startswith(i1_prefix))
            and not (i5_exact and p == i5_exact)
        )
        if total_junk_len < args.jc:
            raise AssertionError(f"expected >= {args.jc} junk packets in [{args.jmin},{args.jmax}], found {total_junk_len}")

    if h1_r and args.s1 >= min_pad_for_hpk and init_hdr_count < 1:
        raise AssertionError(f"expected >= 1 Initiation matching H1={h1_r} at S1={args.s1}, found {init_hdr_count}")
    if h2_r and args.s2 >= min_pad_for_hpk and resp_hdr_count < 1:
        raise AssertionError(f"expected >= 1 Response matching H2={h2_r} at S2={args.s2}, found {resp_hdr_count}")
    if h4_r and args.s4 >= min_pad_for_hpk:
        if transport_hdr_count < 1:
            raise AssertionError(f"expected >= 1 Transport matching H4={h4_r} at S4={args.s4}, found {transport_hdr_count}")
        if h4_r[1] > h4_r[0] and transport_hdr_count >= 8 and len(distinct_h4) < 2:
            raise AssertionError(f"expected randomized H4 values across {transport_hdr_count} transport packets, got {distinct_h4}")
    if args.expect_trailers and not trailer_observed:
        raise AssertionError("expected random_trailers to lengthen at least one Initiation or Response packet beyond S+base")

    print(
        f"PCAP_OK total_udp={len(udp_payloads)} min_len={min(len(p[2]) for p in udp_payloads)} "
        f"max_len={max(len(p[2]) for p in udp_payloads)} i1={found_i1} i5={found_i5} std_wg_plain=False "
        f"init_hpk={init_hdr_count} resp_hpk={resp_hdr_count} cookie_hpk={cookie_hdr_count} "
        f"transport_hpk={transport_hdr_count} distinct_h4={len(distinct_h4)} trailer_observed={trailer_observed}"
    )


def _parse_cps_spec(spec_str: str) -> tuple[int, bytes, str]:
    parts = spec_str.split(":", 2)
    if len(parts) != 3:
        raise ValueError(f"invalid --cps-specs {spec_str!r}, expected <len>:<hex_prefix>:<mode>")
    length = int(parts[0])
    hex_prefix = bytes.fromhex(parts[1]) if parts[1] else b""
    mode = parts[2]
    if mode not in ("b", "prefix_b", "prefix_bt", "rc", "rd"):
        raise ValueError(f"unsupported CPS mode {mode!r} in {spec_str!r}")
    return length, hex_prefix, mode


def _matches_cps_spec(spec: tuple[int, bytes, str], payload: bytes, now_ts: int) -> bool:
    exp_len, prefix, mode = spec
    if len(payload) != exp_len:
        return False
    if prefix and not payload.startswith(prefix):
        return False
    if mode == "b":
        return payload == prefix
    if mode == "prefix_bt":
        off = len(prefix)
        if len(payload) < off + 4:
            return False
        ts = struct.unpack(">I", payload[off : off + 4])[0]
        return abs(now_ts - ts) <= 120
    if mode == "rc":
        return all((65 <= b <= 90) or (97 <= b <= 122) for b in payload)
    if mode == "rd":
        return all(48 <= b <= 57 for b in payload)
    return True


def _unmask_transport_hdr(payload: bytes, pad: int, hpk_bytes: bytes | None) -> bytes:
    if not hpk_bytes:
        return payload[pad : pad + 16]
    ks = _chacha20_block(hpk_bytes, 0, payload[:12])
    return bytes(payload[pad + i] ^ ks[i] for i in range(16))


def _analyze_pcap_for_compare(
    label: str,
    pcap_path: str,
    srv_port: int,
    s1: int,
    s2: int,
    s3: int,
    s4: int,
    h1_r: tuple[int, int],
    h2_r: tuple[int, int],
    h3_r: tuple[int, int],
    h4_r: tuple[int, int],
    jc: int,
    jmin: int,
    jmax: int,
    hpk_bytes: bytes | None,
    cps_specs: list[tuple[int, bytes, str]],
    random_trailers: bool,
) -> dict:
    udp_payloads = _parse_udp_pcap(pcap_path, srv_port)
    now_ts = int(time.time())
    obfuscated = (
        s1 > 0
        or s2 > 0
        or s3 > 0
        or s4 > 0
        or hpk_bytes is not None
        or h1_r != (1, 1)
        or h2_r != (2, 2)
        or h3_r != (3, 3)
        or h4_r != (4, 4)
        or jc > 0
        or len(cps_specs) > 0
        or random_trailers
    )
    min_hpk_pad = 12 if hpk_bytes else 0

    def is_init(sport: int, dport: int, p: bytes) -> bool:
        if dport != srv_port or s1 < min_hpk_pad:
            return False
        if len(p) < s1 + 148 or (not random_trailers and len(p) != s1 + 148):
            return False
        raw_u, dec_u = _read_wire_type(p, s1, hpk_bytes)
        if not (h1_r[0] <= dec_u <= h1_r[1]):
            return False
        if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
            raise AssertionError(f"[{label}] Init header was not HPK-masked: raw={raw_u} dec={dec_u}")
        return True

    def is_resp(sport: int, dport: int, p: bytes) -> bool:
        if sport != srv_port or s2 < min_hpk_pad:
            return False
        if len(p) < s2 + 92 or (not random_trailers and len(p) != s2 + 92):
            return False
        raw_u, dec_u = _read_wire_type(p, s2, hpk_bytes)
        if not (h2_r[0] <= dec_u <= h2_r[1]):
            return False
        if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
            raise AssertionError(f"[{label}] Response header was not HPK-masked: raw={raw_u} dec={dec_u}")
        return True

    def is_cookie(sport: int, dport: int, p: bytes) -> bool:
        if s3 < min_hpk_pad or len(p) < s3 + 64 or (not random_trailers and len(p) != s3 + 64):
            return False
        raw_u, dec_u = _read_wire_type(p, s3, hpk_bytes)
        if not (h3_r[0] <= dec_u <= h3_r[1]):
            return False
        if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
            raise AssertionError(f"[{label}] Cookie header was not HPK-masked: raw={raw_u} dec={dec_u}")
        return True

    def is_transport(p: bytes) -> tuple[bool, int | None]:
        if s4 < min_hpk_pad or len(p) < s4 + 32:
            return False, None
        raw_u, dec_u = _read_wire_type(p, s4, hpk_bytes)
        if not (h4_r[0] <= dec_u <= h4_r[1]):
            return False, None
        if hpk_bytes and (raw_u == dec_u or raw_u in (1, 2, 3, 4)):
            raise AssertionError(f"[{label}] Transport header was not HPK-masked: raw={raw_u} dec={dec_u}")
        return True, dec_u

    first_init_idx = None
    for idx, (sp, dp, p) in enumerate(udp_payloads):
        if is_init(sp, dp, p):
            first_init_idx = idx
            break
    if first_init_idx is None:
        raise AssertionError(f"[{label}] no Handshake Initiation found in {pcap_path}")

    pre_consumed: set[int] = set()
    pre_c2s_indices = [i for i in range(first_init_idx) if udp_payloads[i][1] == srv_port]
    pos = 0
    if cps_specs:
        if len(pre_c2s_indices) < len(cps_specs):
            raise AssertionError(
                f"[{label}] expected {len(cps_specs)} pre-handshake CPS packets before Initiation, got {len(pre_c2s_indices)}"
            )
        for spec_idx, spec in enumerate(cps_specs):
            pkt_idx = pre_c2s_indices[pos]
            payload = udp_payloads[pkt_idx][2]
            if not _matches_cps_spec(spec, payload, now_ts):
                raise AssertionError(
                    f"[{label}] pre-handshake CPS I{spec_idx + 1} mismatch: spec={spec} len={len(payload)} hex={payload[:16].hex()}"
                )
            pre_consumed.add(pkt_idx)
            pos += 1

    first_junk_count = 0
    for pkt_idx in pre_c2s_indices[pos:]:
        plen = len(udp_payloads[pkt_idx][2])
        if jc == 0 or plen < jmin or plen > jmax:
            raise AssertionError(f"[{label}] unexpected non-junk pre-handshake packet len={plen} (jc={jc} [{jmin},{jmax}])")
        pre_consumed.add(pkt_idx)
        first_junk_count += 1
    if first_junk_count != jc:
        raise AssertionError(f"[{label}] expected exact jc={jc} junk packets before first Initiation, got {first_junk_count}")

    # Allow an optional retransmission CPS/junk sequence after first_init_idx if handshake retried.
    init_sizes: list[int] = []
    resp_sizes: list[int] = []
    cookie_sizes: list[int] = []
    data_transport_sizes: list[int] = []
    all_transport_sizes: list[int] = []
    distinct_h4: set[int] = set()
    counters_c2s: list[int] = []
    counters_s2c: list[int] = []
    all_sizes: list[int] = []

    i = first_init_idx
    while i < len(udp_payloads):
        if i in pre_consumed:
            i += 1
            continue
        sp, dp, p = udp_payloads[i]
        all_sizes.append(len(p))

        if obfuscated:
            if len(p) == 148 and struct.unpack("<I", p[:4])[0] == 1:
                raise AssertionError(f"[{label}] observed un-obfuscated WG Initiation (148B type=1)")
            if len(p) == 92 and struct.unpack("<I", p[:4])[0] == 2:
                raise AssertionError(f"[{label}] observed un-obfuscated WG Response (92B type=2)")
            if len(p) >= 32 and struct.unpack("<I", p[:4])[0] == 4 and (s4 > 0 or hpk_bytes is not None or not h4_r[0] <= 4 <= h4_r[1]):
                raise AssertionError(f"[{label}] observed un-obfuscated WG Transport header (type=4)")

        if is_init(sp, dp, p):
            init_sizes.append(len(p))
            i += 1
            continue
        if is_resp(sp, dp, p):
            resp_sizes.append(len(p))
            i += 1
            continue
        if is_cookie(sp, dp, p):
            cookie_sizes.append(len(p))
            i += 1
            continue
        is_tr, dec_h4 = is_transport(p)
        if is_tr:
            assert dec_h4 is not None
            hdr = _unmask_transport_hdr(p, s4, hpk_bytes)
            receiver_idx = struct.unpack("<I", hdr[4:8])[0]
            counter = struct.unpack("<Q", hdr[8:16])[0]
            if receiver_idx == 0:
                raise AssertionError(f"[{label}] transport packet has zero receiver index")
            if dp == srv_port:
                counters_c2s.append(counter)
            else:
                counters_s2c.append(counter)
            distinct_h4.add(dec_h4)
            all_transport_sizes.append(len(p))
            if random_trailers or len(p) >= s4 + 32 + 92:
                data_transport_sizes.append(len(p))
            i += 1
            continue

        # Check if this belongs to a handshake retransmission burst (CPS + Jc) before another Initiation.
        if dp == srv_port and cps_specs and any(_matches_cps_spec(sp_cps, p, now_ts) for sp_cps in cps_specs):
            i += 1
            continue
        if dp == srv_port and jc > 0 and jmin <= len(p) <= jmax:
            i += 1
            continue
        raise AssertionError(f"[{label}] unclassified UDP packet idx={i} sport={sp} dport={dp} len={len(p)} hex={p[:24].hex()}")

    for dir_name, counters in (("c2s", counters_c2s), ("s2c", counters_s2c)):
        if len(counters) < 25:
            raise AssertionError(f"[{label}] expected >= 25 {dir_name} transport packets, got {len(counters)}")
        for k in range(len(counters) - 1):
            if counters[k] >= counters[k + 1]:
                raise AssertionError(f"[{label}] {dir_name} transport counters not strictly increasing at idx {k}: {counters[k]} -> {counters[k + 1]}")

    if not init_sizes or not resp_sizes:
        raise AssertionError(f"[{label}] missing handshake packets: init={len(init_sizes)} resp={len(resp_sizes)}")

    return {
        "init_sizes": init_sizes,
        "resp_sizes": resp_sizes,
        "cookie_sizes": cookie_sizes,
        "data_transport_sizes": data_transport_sizes,
        "all_transport_sizes": all_transport_sizes,
        "distinct_h4": distinct_h4,
        "c2s_count": len(counters_c2s),
        "s2c_count": len(counters_s2c),
        "max_len": max(all_sizes),
    }


def cmd_compare_pcaps(args):
    h1_r = _parse_h_range(args.h1)
    h2_r = _parse_h_range(args.h2)
    h3_r = _parse_h_range(args.h3)
    h4_r = _parse_h_range(args.h4)
    assert h1_r and h2_r and h3_r and h4_r

    hpk_bytes: bytes | None = None
    if args.hpk:
        hpk_bytes = base64.b64decode(args.hpk)
        if len(hpk_bytes) != 32:
            raise ValueError(f"--hpk must decode to 32 bytes, got {len(hpk_bytes)}")

    cps_specs = [_parse_cps_spec(s) for s in args.cps_specs]
    ref_port = args.ref_port if args.ref_port > 0 else args.port
    ours_port = args.ours_port if args.ours_port > 0 else args.port

    ref = _analyze_pcap_for_compare(
        "ref", args.ref_pcap, ref_port, args.s1, args.s2, args.s3, args.s4,
        h1_r, h2_r, h3_r, h4_r, args.jc, args.jmin, args.jmax, hpk_bytes, cps_specs, args.random_trailers,
    )
    ours = _analyze_pcap_for_compare(
        "ours", args.ours_pcap, ours_port, args.s1, args.s2, args.s3, args.s4,
        h1_r, h2_r, h3_r, h4_r, args.jc, args.jmin, args.jmax, hpk_bytes, cps_specs, args.random_trailers,
    )

    if args.expect_distinct_h4:
        if len(ref["distinct_h4"]) < 2 or len(ours["distinct_h4"]) < 2:
            raise AssertionError(
                f"expected >= 2 distinct H4 values in both captures, got ref={len(ref['distinct_h4'])} ours={len(ours['distinct_h4'])}"
            )

    ref_data_set = sorted(set(ref["data_transport_sizes"]))
    ours_data_set = sorted(set(ours["data_transport_sizes"]))
    if not args.random_trailers:
        want_init = {args.s1 + 148}
        want_resp = {args.s2 + 92}
        if set(ref["init_sizes"]) != want_init or set(ours["init_sizes"]) != want_init:
            raise AssertionError(f"Init size mismatch: want={want_init} ref={set(ref['init_sizes'])} ours={set(ours['init_sizes'])}")
        if set(ref["resp_sizes"]) != want_resp or set(ours["resp_sizes"]) != want_resp:
            raise AssertionError(f"Resp size mismatch: want={want_resp} ref={set(ref['resp_sizes'])} ours={set(ours['resp_sizes'])}")
        if args.expect_exact_transport_sizes:
            if ref_data_set != ours_data_set or len(ref_data_set) < 5:
                raise AssertionError(f"Exact transport size set mismatch: ref={ref_data_set} ours={ours_data_set}")
    else:
        if min(ref["init_sizes"]) < args.s1 + 148 or min(ours["init_sizes"]) < args.s1 + 148:
            raise AssertionError(f"RandomTrailers Init shorter than s1+148: ref={ref['init_sizes']} ours={ours['init_sizes']}")
        if min(ref["resp_sizes"]) < args.s2 + 92 or min(ours["resp_sizes"]) < args.s2 + 92:
            raise AssertionError(f"RandomTrailers Resp shorter than s2+92: ref={ref['resp_sizes']} ours={ours['resp_sizes']}")
        if ref["max_len"] > 1472 or ours["max_len"] > 1472:
            raise AssertionError(f"Wire UDP payload exceeded 1472B MTU budget: ref_max={ref['max_len']} ours_max={ours['max_len']}")
        if len(ref_data_set) <= 5 or len(ours_data_set) <= 5:
            raise AssertionError(f"Expected randomized transport size spread (>5 distinct sizes), got ref={len(ref_data_set)} ours={len(ours_data_set)}")

    print(
        f"COMPARE_PCAPS_OK ref_init={sorted(set(ref['init_sizes']))} ours_init={sorted(set(ours['init_sizes']))} "
        f"ref_resp={sorted(set(ref['resp_sizes']))} ours_resp={sorted(set(ours['resp_sizes']))} "
        f"ref_data_sizes={ref_data_set if not args.random_trailers else len(ref_data_set)} "
        f"ours_data_sizes={ours_data_set if not args.random_trailers else len(ours_data_set)} "
        f"distinct_h4=({len(ref['distinct_h4'])},{len(ours['distinct_h4'])}) "
        f"pkts=({ref['c2s_count']}/{ref['s2c_count']},{ours['c2s_count']}/{ours['s2c_count']})"
    )


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    s_srv = sub.add_parser("echo-server")
    s_srv.add_argument("--bind", default="0.0.0.0")
    s_srv.add_argument("--tcp-port", type=int, default=9000)
    s_srv.add_argument("--udp-port", type=int, default=9001)

    s_tcp = sub.add_parser("tcp-check")
    s_tcp.add_argument("--socks", default="")
    s_tcp.add_argument("--src-ip", default="")
    s_tcp.add_argument("--dst-ip", default="")
    s_tcp.add_argument("--dst-host", default="")
    s_tcp.add_argument("--dst-port", type=int, required=True)
    s_tcp.add_argument("--bytes", type=int, default=262144)
    s_tcp.add_argument("--chunk", type=int, default=16384)
    s_tcp.add_argument("--timeout", type=float, default=15.0)

    s_bt = sub.add_parser("bench-tcp")
    s_bt.add_argument("--socks", default="")
    s_bt.add_argument("--src-ip", default="")
    s_bt.add_argument("--dst-ip", default="")
    s_bt.add_argument("--dst-host", default="")
    s_bt.add_argument("--dst-port", type=int, required=True)
    s_bt.add_argument("--bytes", type=int, default=33554432)
    s_bt.add_argument("--chunk", type=int, default=65536)
    s_bt.add_argument("--timeout", type=float, default=60.0)

    s_udp = sub.add_parser("udp-check")
    s_udp.add_argument("--socks", default="")
    s_udp.add_argument("--src-ip", default="")
    s_udp.add_argument("--src-port", type=int, default=0)
    s_udp.add_argument("--dst-ip", required=True)
    s_udp.add_argument("--dst-port", type=int, required=True)
    s_udp.add_argument("--count", type=int, default=20)
    s_udp.add_argument("--size", type=int, default=512)
    s_udp.add_argument("--timeout", type=float, default=12.0)

    s_up = sub.add_parser("udp-probe")
    s_up.add_argument("--socks", default="")
    s_up.add_argument("--src-ip", default="")
    s_up.add_argument("--src-port", type=int, default=0)
    s_up.add_argument("--dst-ip", required=True)
    s_up.add_argument("--dst-port", type=int, required=True)
    s_up.add_argument("--sizes", default="64,128,300,700,1100")
    s_up.add_argument("--count", type=int, default=5)
    s_up.add_argument("--timeout", type=float, default=12.0)

    s_pc = sub.add_parser("verify-pcap")
    s_pc.add_argument("--pcap", required=True)
    s_pc.add_argument("--port", type=int, default=51820)
    s_pc.add_argument("--i1-hex", default="")
    s_pc.add_argument("--i5-hex", default="")
    s_pc.add_argument("--jc", type=int, default=0)
    s_pc.add_argument("--jmin", type=int, default=0)
    s_pc.add_argument("--jmax", type=int, default=0)
    s_pc.add_argument("--min-init-len", type=int, default=164)
    s_pc.add_argument("--hpk", default="")
    s_pc.add_argument("--s1", type=int, default=-1)
    s_pc.add_argument("--s2", type=int, default=-1)
    s_pc.add_argument("--s3", type=int, default=-1)
    s_pc.add_argument("--s4", type=int, default=-1)
    s_pc.add_argument("--h1", default="")
    s_pc.add_argument("--h2", default="")
    s_pc.add_argument("--h3", default="")
    s_pc.add_argument("--h4", default="")
    s_pc.add_argument("--expect-trailers", action="store_true")

    s_cmp = sub.add_parser("compare-pcaps")
    s_cmp.add_argument("--ref-pcap", required=True)
    s_cmp.add_argument("--ours-pcap", required=True)
    s_cmp.add_argument("--port", type=int, default=51820)
    s_cmp.add_argument("--ref-port", type=int, default=0)
    s_cmp.add_argument("--ours-port", type=int, default=0)
    s_cmp.add_argument("--s1", type=int, default=0)
    s_cmp.add_argument("--s2", type=int, default=0)
    s_cmp.add_argument("--s3", type=int, default=0)
    s_cmp.add_argument("--s4", type=int, default=0)
    s_cmp.add_argument("--h1", default="1")
    s_cmp.add_argument("--h2", default="2")
    s_cmp.add_argument("--h3", default="3")
    s_cmp.add_argument("--h4", default="4")
    s_cmp.add_argument("--jc", type=int, default=0)
    s_cmp.add_argument("--jmin", type=int, default=0)
    s_cmp.add_argument("--jmax", type=int, default=0)
    s_cmp.add_argument("--hpk", default="")
    s_cmp.add_argument("--cps-specs", action="append", default=[])
    s_cmp.add_argument("--random-trailers", action="store_true")
    s_cmp.add_argument("--expect-exact-transport-sizes", action="store_true")
    s_cmp.add_argument("--expect-distinct-h4", action="store_true")

    sub.add_parser("gen-hpk")

    args = p.parse_args()
    if args.cmd == "echo-server":
        run_echo_server(args.bind, args.tcp_port, args.udp_port)
    elif args.cmd == "tcp-check":
        cmd_tcp_check(args)
    elif args.cmd == "bench-tcp":
        cmd_bench_tcp(args)
    elif args.cmd == "udp-check":
        cmd_udp_check(args)
    elif args.cmd == "udp-probe":
        cmd_udp_probe(args)
    elif args.cmd == "verify-pcap":
        cmd_verify_pcap(args)
    elif args.cmd == "compare-pcaps":
        cmd_compare_pcaps(args)
    elif args.cmd == "gen-hpk":
        while True:
            raw = os.urandom(32)
            if any(raw):
                print(base64.b64encode(raw).decode())
                break


if __name__ == "__main__":
    main()
