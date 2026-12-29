#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""An HTTP/2 (h2c) POST whose body arrives in many small DATA frames, for `e2e/cut-body.sh` (D224).

    e2e/h2-frames.py <host:port> <header padding> <body file>

HAProxy keeps each DATA frame it reads in a block of its own, 8 bytes of bookkeeping apiece, so a body sent a byte at
a time fills its buffer with far less than the window's worth of data. The first SLOW frames carry one byte and are
a millisecond apart, so that HAProxy reads them one by one; the rest of the body follows in large frames. Prints the
status of the response (`0` when there is none) and nothing else. Standard library only.
"""
import socket
import struct
import sys
import time

SLOW = 2200
GAP = 0.001
STATUS_INDEXED = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}


def frame(kind, flags, stream, payload):
    return struct.pack(">I", len(payload))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + payload


def integer(value, prefix_bits, first):
    top = (1 << prefix_bits) - 1
    if value < top:
        return bytes([first | value])
    out = bytes([first | top])
    value -= top
    while value >= 128:
        out += bytes([value % 128 + 128])
        value //= 128
    return out + bytes([value])


def literal(name, value):
    """A header with a literal name and value, not indexed, not Huffman coded."""
    return b"\x00" + integer(len(name), 7, 0) + name + integer(len(value), 7, 0) + value


def status_of(block):
    """The `:status` of a HEADERS block as HAProxy writes it: indexed, or a literal on name 8 without Huffman."""
    first = block[0]
    if first & 0x80:
        return STATUS_INDEXED.get(first & 0x7F, 0)
    name = first & 0x3F if first & 0xC0 == 0x40 else first & 0x0F
    if name != 8 or block[1] & 0x80:
        return 0
    return int(block[2 : 2 + (block[1] & 0x7F)])


def main():
    hostport, pad, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    host, port = hostport.rsplit(":", 1)
    with open(path, "rb") as handle:
        body = handle.read()
    headers = b"\x83\x86\x84" + literal(b":authority", hostport.encode())
    headers += literal(b"content-type", b"application/x-www-form-urlencoded")
    if pad:
        headers += literal(b"x-pad", b"b" * pad)
    sock = socket.create_connection((host, int(port)), timeout=15)
    out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 0x4, 1, headers)
    try:
        sock.sendall(out)
        for i in range(min(SLOW, len(body))):
            sock.sendall(frame(0, 0, 1, body[i : i + 1]))
            time.sleep(GAP)
        rest = body[SLOW:]
        pieces = [rest[i : i + 16000] for i in range(0, len(rest), 16000)] or [b""]
        for i, piece in enumerate(pieces):
            sock.sendall(frame(0, 1 if i == len(pieces) - 1 else 0, 1, piece))
    except OSError:
        pass  # HAProxy may answer, and close, before the end of the body
    status, buffer = 0, b""
    try:
        while status == 0:
            while len(buffer) < 9 or len(buffer) < 9 + int.from_bytes(buffer[:3], "big"):
                chunk = sock.recv(65536)
                if not chunk:
                    raise EOFError
                buffer += chunk
            size = int.from_bytes(buffer[:3], "big")
            kind, flags = buffer[3], buffer[4]
            payload = buffer[9 : 9 + size]
            buffer = buffer[9 + size :]
            if kind == 4 and not flags & 1:
                sock.sendall(frame(4, 1, 0, b""))
            elif kind == 1:
                status = status_of(payload)
            elif kind in (3, 7):
                break
    except (OSError, EOFError):
        pass
    print(status)


main()
