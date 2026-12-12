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


def cmd_tcp_check(args):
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

    rt = threading.Thread(target=reader, daemon=True)
    rt.start()

    chunk_size = args.chunk
    off = 0
    while off < len(payload):
        end = min(off + chunk_size, len(payload))
        sock.sendall(payload[off:end])
        off = end

    rt.join(timeout=timeout)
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
    print(f"TCP_OK bytes={len(payload)} sha256={sent_hash[:16]}")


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


def cmd_verify_pcap(args):
    with open(args.pcap, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise AssertionError(f"pcap too small: {len(data)} bytes")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise AssertionError(f"unexpected pcap magic: {magic.hex()}")

    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype == 1:
        l2_len = 14
    elif linktype == 113:
        l2_len = 16
    else:
        raise AssertionError(f"unsupported pcap linktype: {linktype}")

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
        if args.port and (sport != args.port and dport != args.port):
            continue
        payload = ip[ihl + 8 : ihl + ulen]
        udp_payloads.append((sport, dport, payload))

    if not udp_payloads:
        raise AssertionError("no UDP packets captured in pcap")

    i1_prefix = bytes.fromhex(args.i1_hex) if args.i1_hex else b""
    i5_exact = bytes.fromhex(args.i5_hex) if args.i5_hex else b""

    found_i1 = False
    found_i5 = False
    junk_before_handshake = 0
    handshake_seen = False

    for _, dport, payload in udp_payloads:
        if i1_prefix and payload.startswith(i1_prefix):
            found_i1 = True
        if i5_exact and payload == i5_exact:
            found_i5 = True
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

    if i1_prefix and not found_i1:
        raise AssertionError(f"I1 prefix {args.i1_hex} not observed in captured UDP payloads")
    if i5_exact and not found_i5:
        raise AssertionError(f"I5 exact payload {args.i5_hex} not observed in captured UDP payloads")
    if args.jc > 0 and junk_before_handshake < args.jc:
        # Note: handshake packet might also fall in [jmin, jmax] check above or I2..I4 packets might precede; count junk-length packets >= jc overall.
        total_junk_len = sum(
            1 for _, dp, p in udp_payloads
            if dp == args.port and args.jmin <= len(p) <= args.jmax
            and not (i1_prefix and p.startswith(i1_prefix))
            and not (i5_exact and p == i5_exact)
        )
        if total_junk_len < args.jc:
            raise AssertionError(f"expected >= {args.jc} junk packets in [{args.jmin},{args.jmax}], found {total_junk_len}")

    print(
        f"PCAP_OK total_udp={len(udp_payloads)} min_len={min(len(p[2]) for p in udp_payloads)} "
        f"max_len={max(len(p[2]) for p in udp_payloads)} i1={found_i1} i5={found_i5} std_wg_plain=False"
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

    s_udp = sub.add_parser("udp-check")
    s_udp.add_argument("--socks", default="")
    s_udp.add_argument("--src-ip", default="")
    s_udp.add_argument("--src-port", type=int, default=0)
    s_udp.add_argument("--dst-ip", required=True)
    s_udp.add_argument("--dst-port", type=int, required=True)
    s_udp.add_argument("--count", type=int, default=20)
    s_udp.add_argument("--size", type=int, default=512)
    s_udp.add_argument("--timeout", type=float, default=12.0)

    s_pc = sub.add_parser("verify-pcap")
    s_pc.add_argument("--pcap", required=True)
    s_pc.add_argument("--port", type=int, default=51820)
    s_pc.add_argument("--i1-hex", default="")
    s_pc.add_argument("--i5-hex", default="")
    s_pc.add_argument("--jc", type=int, default=0)
    s_pc.add_argument("--jmin", type=int, default=0)
    s_pc.add_argument("--jmax", type=int, default=0)
    s_pc.add_argument("--min-init-len", type=int, default=164)

    sub.add_parser("gen-hpk")

    args = p.parse_args()
    if args.cmd == "echo-server":
        run_echo_server(args.bind, args.tcp_port, args.udp_port)
    elif args.cmd == "tcp-check":
        cmd_tcp_check(args)
    elif args.cmd == "udp-check":
        cmd_udp_check(args)
    elif args.cmd == "verify-pcap":
        cmd_verify_pcap(args)
    elif args.cmd == "gen-hpk":
        while True:
            raw = os.urandom(32)
            if any(raw):
                print(base64.b64encode(raw).decode())
                break


if __name__ == "__main__":
    main()
