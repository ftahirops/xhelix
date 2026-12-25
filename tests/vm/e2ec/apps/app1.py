import sys, time
sys.path.insert(0, "/opt/e2e")
from common import *
n = 0
while True:
    n += 1
    for name, fn in (("ext", lambda: tls_get("1.1.1.1")), ("int", lambda: http_get("127.0.0.1", 9101))):
        try:
            log("app1", name, "OK", fn())
        except Exception as e:
            log("app1", name, "FAIL", err(e))
    time.sleep(3)
