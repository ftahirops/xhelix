import socket, ssl, sys, time, errno, os

# Plain egress app of the chain proof. Every loop: 1.1.1.1:443 (learned and
# approved), the local server 127.0.0.1:9301 (learned and approved), and on
# every 3rd loop 8.8.8.8:443 (learned, REJECTED by the owner). With
# EXTRA=ip:port in /opt/chain/extra it also tries that destination (never
# learned).

def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)

def tcp(ip, port, tls=False, timeout=3):
    s = socket.create_connection((ip, port), timeout=timeout)
    if tls:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=ip)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    d = s.recv(32); s.close(); return d[:12]

def err(e):
    n = getattr(e, "errno", None)
    return "%s(%s)" % (errno.errorcode.get(n, n), type(e).__name__)

n = 0
while True:
    n += 1
    targets = [("1.1.1.1", 443, True), ("127.0.0.1", 9301, False)]
    if n % 3 == 0:
        targets.append(("8.8.8.8", 443, True))
    try:
        extra = open("/opt/chain/extra").read().strip()
        if extra:
            h, p = extra.rsplit(":", 1)
            targets.append((h, int(p), True))
    except OSError:
        pass
    for ip, port, tls in targets:
        try:
            log("egress", ip, port, "OK", tcp(ip, port, tls))
        except Exception as e:
            log("egress", ip, port, "FAIL", err(e))
    time.sleep(1)
