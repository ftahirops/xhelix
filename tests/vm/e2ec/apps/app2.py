import sys, time, threading, http.server, socketserver
sys.path.insert(0, "/opt/e2e")
from common import *

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = b"app2-ok\n"
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass

class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

def up():
    while True:
        try: log("app2 upstream OK", tls_get("1.1.1.1"))
        except Exception as e: log("app2 upstream FAIL", err(e))
        time.sleep(5)
threading.Thread(target=up, daemon=True).start()
T(("0.0.0.0", 9201), H).serve_forever()
