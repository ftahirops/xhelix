# Fresh-learn probe: a pure client (getaddrinfo + TLS) that also listens on a REAL port 7777 (and nothing else).
import socket, threading, time, sys
sys.path.insert(0, "/opt/e2e")
from common import *
def srv():
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("0.0.0.0", 7777)); l.listen(8)
    while True:
        c, _ = l.accept(); c.close()
threading.Thread(target=srv, daemon=True).start()
while True:
    try:
        ip = socket.getaddrinfo("example.com", 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        log("app7", ip, tls_get(ip, host="example.com"))
    except Exception as e:
        log("app7 FAIL", err(e))
    time.sleep(5)
