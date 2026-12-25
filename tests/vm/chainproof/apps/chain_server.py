import socket, ssl, sys, time, threading, http.server, socketserver

# Inbound server of the chain proof: listens on tcp/9301 and, so that it has
# egress evidence of its own, talks to 1.1.1.1:443 every 2 seconds.

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"chain-ok\n"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def up():
    while True:
        try:
            s = socket.create_connection(("1.1.1.1", 443), timeout=3)
            ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
            t = ctx.wrap_socket(s, server_hostname="1.1.1.1"); t.sendall(b"GET / HTTP/1.0\r\n\r\n"); t.recv(16); t.close()
        except Exception as e:
            print("upstream FAIL", e, flush=True)
        time.sleep(2)

threading.Thread(target=up, daemon=True).start()
T(("0.0.0.0", 9301), H).serve_forever()
