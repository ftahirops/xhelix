import sys, time, socket
sys.path.insert(0, "/opt/e2e")
from common import *
while True:
    for host in ("one.one.one.one", "example.com"):
        try:
            ai = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            ip = ai[0][4][0]
        except Exception as e:
            log("app4 resolve", host, "FAIL", err(e)); continue
        try: log("app4", host, ip, "OK", tls_get(ip, host=host))
        except Exception as e: log("app4", host, ip, "FAIL", err(e))
    time.sleep(10)
