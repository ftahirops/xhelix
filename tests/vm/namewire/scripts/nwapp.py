import errno, socket, time

# Workload of the namewire proof: every 0.5 s try the two documentation
# addresses the test name rotates between. Allowed by the cage -> the SYN goes
# out and the 0.3 s attempt times out (nothing answers); refused by the cage ->
# EPERM at once. Logged as "<ip> EPERM" or "<ip> open".
IPS = ("203.0.113.50", "203.0.113.51")
while True:
    out = []
    for ip in IPS:
        s = socket.socket()
        s.settimeout(0.3)
        rc = s.connect_ex((ip, 18443))
        s.close()
        out.append("%s %s" % (ip, "EPERM" if rc == errno.EPERM else "open(rc=%s)" % errno.errorcode.get(rc, rc)))
    print("NWAPP", " | ".join(out), flush=True)
    time.sleep(0.5)
