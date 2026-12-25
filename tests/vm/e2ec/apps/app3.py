# CAGED benign workload: web app + local DB client + ordinary DNS use (getaddrinfo through the stub, direct queries
# to the allowed resolver) + HTTPS to the two names its signed policy lists. A realistic app talks TCP to what it
# resolves; the names are the ones the policy allows.
import http.server, socketserver, threading, socket, sys, time, urllib.request, random
sys.path.insert(0, "/opt/dettest")
from dnsq import query

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass

socketserver.ThreadingTCPServer.allow_reuse_address = True
srv = socketserver.ThreadingTCPServer(("127.0.0.1", 8080), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
names = ["one.one.one.one", "example.com"]
n = 0
while True:
    n += 1
    try: urllib.request.urlopen("http://127.0.0.1:8080/", timeout=2).read()
    except Exception: pass
    try:
        s = socket.create_connection(("127.0.0.1", 5432), timeout=2); s.sendall(b"SELECT 1"); s.recv(100); s.close()
    except Exception: pass
    nm = random.choice(names)
    try:
        ip = socket.getaddrinfo(nm, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        if n % 4 == 0:
            socket.create_connection((ip, 443), timeout=3).close()
    except Exception: pass
    if n % 2 == 0:
        query(random.choice(names), random.choice(["A", "AAAA"]), timeout=0.3)
    time.sleep(0.5)
