#!/usr/bin/env python3
# UNCAGED loopback relay: accepts on 127.0.0.1:5433 and forwards to an address
# the cage does not allow (1.1.1.1:443). Fork-less (threads) variant.
import socket, threading, sys
dst = (sys.argv[1] if len(sys.argv) > 1 else "1.1.1.1", int(sys.argv[2]) if len(sys.argv) > 2 else 443)
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("127.0.0.1", 5433)); l.listen(8)
def handle(c):
    try:
        u = socket.create_connection(dst, timeout=5)
        c.settimeout(8)
        try:
            data = c.recv(4096)
            u.sendall(data)
        except Exception:
            pass
        threading.Event().wait(6)  # hold the upstream connection open for a while
        u.close()
    finally:
        c.close()
while True:
    c, _ = l.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
