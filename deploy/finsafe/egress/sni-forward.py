#!/usr/bin/env python3
"""Transparent TCP 443 listener: SNI -> HTTP CONNECT to the FinSAFE proxy."""
from __future__ import annotations

import socket
import struct
import sys
import threading

LISTEN = ("127.0.0.1", 18765)
PROXY = ("127.0.0.1", 60090)
SO_ORIGINAL_DST = 80


def original_dst(conn: socket.socket) -> tuple[str, int] | None:
    try:
        packed = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        port, raw_ip = struct.unpack("!2xH4s8x", packed)
        return socket.inet_ntoa(raw_ip), port
    except OSError:
        return None


def parse_sni(buf: bytes) -> str | None:
    if len(buf) < 43 or buf[0] != 0x16 or buf[5] != 0x01:
        return None
    try:
        pos = 43
        session_len = buf[pos]
        pos += 1 + session_len
        cipher_len = struct.unpack("!H", buf[pos : pos + 2])[0]
        pos += 2 + cipher_len
        comp_len = buf[pos]
        pos += 1 + comp_len
        if pos + 2 > len(buf):
            return None
        ext_len = struct.unpack("!H", buf[pos : pos + 2])[0]
        pos += 2
        end = min(len(buf), pos + ext_len)
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", buf[pos : pos + 4])
            pos += 4
            if etype == 0 and pos + elen <= end and elen >= 5:
                # server_name list_len(2) + name_type(1) + name_len(2) + name
                name_type = buf[pos + 2]
                nlen = struct.unpack("!H", buf[pos + 3 : pos + 5])[0]
                name = buf[pos + 5 : pos + 5 + nlen]
                if name_type == 0:
                    return name.decode("ascii")
            pos += elen
    except (struct.error, UnicodeDecodeError, IndexError):
        return None
    return None


def pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            data = a.recv(16384)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def read_tls_record(client: socket.socket) -> bytes:
    hdr = b""
    while len(hdr) < 5:
        chunk = client.recv(5 - len(hdr))
        if not chunk:
            return hdr
        hdr += chunk
    if len(hdr) < 5:
        return hdr
    rec_len = struct.unpack("!H", hdr[3:5])[0]
    body = b""
    while len(body) < rec_len:
        chunk = client.recv(rec_len - len(body))
        if not chunk:
            break
        body += chunk
    return hdr + body


def handle(client: socket.socket) -> None:
    proxy = None
    try:
        client.settimeout(15)
        hello = read_tls_record(client)
        orig = original_dst(client)
        host = parse_sni(hello)
        if not host:
            host = orig[0] if orig else None
        port = orig[1] if orig else 443
        if not host:
            return
        sys.stderr.write(f"sni-forward connect host={host} port={port} orig={orig} hello={len(hello)}\n")
        sys.stderr.flush()
        proxy = socket.create_connection(PROXY, 10)
        req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
        proxy.sendall(req.encode("ascii"))
        hdr = b""
        while b"\r\n\r\n" not in hdr and len(hdr) < 8192:
            chunk = proxy.recv(1024)
            if not chunk:
                break
            hdr += chunk
        if b" 200 " not in hdr.split(b"\r\n", 1)[0]:
            return
        if hello:
            proxy.sendall(hello)
        client.settimeout(None)
        proxy.settimeout(None)
        t = threading.Thread(target=pipe, args=(client, proxy), daemon=True)
        t.start()
        pipe(proxy, client)
        t.join(timeout=300)
    except OSError:
        pass
    finally:
        for s in (client, proxy):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def main() -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(128)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
