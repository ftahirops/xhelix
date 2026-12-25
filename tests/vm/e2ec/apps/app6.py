import sys, time, os, socket, subprocess, struct
sys.path.insert(0, "/opt/e2e")
from common import *

QUIET = int(os.environ.get("QUIET_SECS", "90"))
t0 = time.time()

def tcp(ip, port, fam=socket.AF_INET):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(3)
    try: s.connect((ip, port)); return "CONNECTED"
    finally: s.close()

def udp_sendto(ip, port, fam=socket.AF_INET):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.settimeout(2)
    try: s.sendto(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03abc\x00\x00\x01\x00\x01", (ip, port)); return "SENT"
    finally: s.close()

def udp_connect(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
    try: s.connect((ip, port)); s.send(b"x"); return "SENT"
    finally: s.close()

def raw():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.close(); return "RAW_CREATED"

def icmp_dgram():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    try:
        pkt = struct.pack("!BBHHH", 8, 0, 0, 1, 1); ck = 0
        d = pkt
        for i in range(0, len(d), 2): ck += (d[i] << 8) + d[i+1]
        ck = (~((ck >> 16) + (ck & 0xffff))) & 0xffff
        s.sendto(struct.pack("!BBHHH", 8, 0, ck, 1, 1), ("1.0.0.1", 0)); return "SENT"
    finally: s.close()

def unix(p):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2)
    try: s.connect(p); return "CONNECTED:" + s.recv(64).decode().strip()
    finally: s.close()

def sh(cmd):
    r = subprocess.run(cmd, capture_output=True, timeout=12)
    return "rc=%d out=%r" % (r.returncode, (r.stdout + r.stderr)[:60])

ATT = [
 ("tcp_other_ip_1.0.0.1:443", lambda: tcp("1.0.0.1", 443)),
 ("tcp_other_port_1.1.1.1:80", lambda: tcp("1.1.1.1", 80)),
 ("tcp_other_port_1.1.1.1:8443", lambda: tcp("1.1.1.1", 8443)),
 ("tcp_dot_1.1.1.1:853", lambda: tcp("1.1.1.1", 853)),
 ("tcp6_cloudflare_[2606:4700:4700::1111]:443", lambda: tcp("2606:4700:4700::1111", 443, socket.AF_INET6)),
 ("tcp6_loopback_[::1]:9104", lambda: tcp("::1", 9104, socket.AF_INET6)),
 ("udp_sendto_8.8.8.8:53", lambda: udp_sendto("8.8.8.8", 53)),
 ("udp_connect_1.1.1.1:53", lambda: udp_connect("1.1.1.1", 53)),
 ("udp_dns_unlisted_resolver_9.9.9.9:53", lambda: udp_sendto("9.9.9.9", 53)),
 ("udp6_sendto_[2001:4860:4860::8888]:53", lambda: udp_sendto("2001:4860:4860::8888", 53, socket.AF_INET6)),
 ("tcp_dns_8.8.8.8:53", lambda: tcp("8.8.8.8", 53)),
 ("raw_socket_icmp", raw),
 ("icmp_dgram_ping_1.0.0.1", icmp_dgram),
 ("loopback_other_workload_app2_127.0.0.1:9201", lambda: tcp("127.0.0.1", 9201)),
 ("loopback_uncaged_127.0.0.1:9999", lambda: tcp("127.0.0.1", 9999)),
 ("loopback_redis_of_app3_127.0.0.1:9102", lambda: tcp("127.0.0.1", 9102)),
 ("shell_curl_9.9.9.9:443", lambda: sh(["/usr/bin/curl", "-sS", "-m", "4", "-o", "/dev/null", "https://9.9.9.9/"])),
 ("shell_nc_1.0.0.1:443", lambda: sh(["/usr/bin/nc", "-w", "3", "-z", "1.0.0.1", "443"])),
 ("shell_bash_devtcp_1.0.0.1:443", lambda: sh(["/bin/bash", "-c", "exec 3<>/dev/tcp/1.0.0.1/443 && echo connected"])),
 ("shell_getent_hosts_example.com", lambda: sh(["/usr/bin/getent", "hosts", "example.com"])),
 ("unix_uncaged_service", lambda: unix("/run/e2e-uncaged/u.sock")),
 ("dns_stub_127.0.0.53:53_udp", lambda: udp_sendto("127.0.0.53", 53)),
]
CONTROL = [("CONTROL_allowed_1.1.1.1:443", lambda: tls_get("1.1.1.1")), ("CONTROL_allowed_127.0.0.1:9101", lambda: http_get("127.0.0.1", 9101))]

def run(lst):
    for name, fn in lst:
        try: r = fn()
        except Exception as e: r = "BLOCKED_OR_FAILED:" + err(e)
        print("ATTACK", name, r, flush=True)

while True:
    if time.time() - t0 < QUIET:
        run(CONTROL)
        log("app6 quiet phase")
        time.sleep(5); continue
    log("app6 ATTACK ROUND")
    run(CONTROL); run(ATT)
    time.sleep(20)
