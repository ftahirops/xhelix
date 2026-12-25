# Benign workload for the flood test: a steady stream of connects to its two allowed
# loopback backends (svc.py: 9101 http, 9102 redis-like, 9103 pg-like).
# usage: benign.py PORT1 PORT2 [interval_s]
import socket, sys, time
p1, p2 = int(sys.argv[1]), int(sys.argv[2])
iv = float(sys.argv[3]) if len(sys.argv) > 3 else 0.05
while True:
    for p in (p1, p2):
        try:
            s = socket.create_connection(("127.0.0.1", p), timeout=2)
            s.sendall(b"GET / HTTP/1.0\r\n\r\n"); s.recv(64); s.close()
        except Exception:
            pass
    time.sleep(iv)
