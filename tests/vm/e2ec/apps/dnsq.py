#!/usr/bin/env python3
# Shared: build and send a raw DNS query over UDP.
import socket, struct, random
def pack_name(n):
    out = b""
    for lab in n.strip(".").split("."):
        out += bytes([len(lab)]) + lab.encode()
    return out + b"\0"
def query(name, qtype, server=("1.1.1.1", 53), timeout=1.0):
    qt = {"A": 1, "TXT": 16, "AAAA": 28, "MX": 15}[qtype]
    msg = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + pack_name(name) + struct.pack(">HH", qt, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(msg, server)
        try:
            s.recvfrom(4096)
        except Exception:
            pass
    finally:
        s.close()
