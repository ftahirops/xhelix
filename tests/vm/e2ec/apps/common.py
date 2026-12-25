import socket, ssl, sys, time, errno

def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)

def tls_get(ip, port=443, host=None, timeout=4):
    s = socket.create_connection((ip, port), timeout=timeout)
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    t = ctx.wrap_socket(s, server_hostname=host or ip)
    t.sendall(b"GET / HTTP/1.0\r\nHost: " + (host or ip).encode() + b"\r\n\r\n")
    d = t.recv(64); t.close(); return d[:12]

def http_get(ip, port, timeout=3):
    s = socket.create_connection((ip, port), timeout=timeout)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n"); d = s.recv(64); s.close(); return d[:12]

def tcp_ping(ip, port, payload=b"PING\r\n", timeout=3):
    s = socket.create_connection((ip, port), timeout=timeout)
    s.sendall(payload); d = s.recv(64); s.close(); return d[:12]

def err(e):
    n = getattr(e, "errno", None)
    return "%s(%s)" % (errno.errorcode.get(n, n), type(e).__name__)
