#!/usr/bin/env python3
# UNCAGED benign "database": answers on 127.0.0.1:5432 and never dials out.
import socket, threading
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
l.bind(("127.0.0.1", 5432)); l.listen(16)
def handle(c):
    try:
        c.settimeout(5)
        d = c.recv(4096)
        c.sendall(b"ROW " + d)
    except Exception:
        pass
    finally:
        c.close()
while True:
    c, _ = l.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
