#!/usr/bin/env python3
# Uncaged local backends: http 9101, redis-like 9102, pg-like 9103, other 9999,
# ipv6 loopback 9104, and a unix socket service. Not enrolled in any workload.
import os, socket, threading, socketserver, http.server

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"backend-ok\n"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 256

class T6(T):
    address_family = socket.AF_INET6

def line_server(port, reply, host="127.0.0.1", fam=socket.AF_INET):
    s = socket.socket(fam, socket.SOCK_STREAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(256)
    def h(c):
        try:
            c.settimeout(3); c.recv(256); c.sendall(reply)
        except Exception: pass
        finally: c.close()
    def loop():
        while True:
            c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

threading.Thread(target=T(("127.0.0.1", 9101), H).serve_forever, daemon=True).start()
line_server(9102, b"+PONG\r\n")
line_server(9103, b"R\x00\x00\x00\x08\x00\x00\x00\x00")
line_server(9999, b"other\n")
line_server(9104, b"v6\n", "::1", socket.AF_INET6)
os.makedirs("/run/e2e-uncaged", exist_ok=True); os.chmod("/run/e2e-uncaged", 0o755)
p = "/run/e2e-uncaged/u.sock"
try: os.unlink(p)
except FileNotFoundError: pass
u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.bind(p); os.chmod(p, 0o666); u.listen(16)
while True:
    c, _ = u.accept()
    try: c.sendall(b"uncaged-unix-service-reached\n")
    except Exception: pass
    c.close()
