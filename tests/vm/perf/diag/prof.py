import sys, time, subprocess, urllib.request
sys.path.insert(0, "/opt/perf")
import perf
mode = sys.argv[1]
perf.sh("printf '[Service]\\nEnvironment=XHELIX_PPROF=127.0.0.1:6060\\n' | sudo tee /etc/systemd/system/xhelix.service.d/50-pprof.conf >/dev/null; sudo systemctl daemon-reload")
perf.switch_mode(mode)
time.sleep(40)
perf.holder(1, True)
import threading
def prof():
    d = urllib.request.urlopen("http://127.0.0.1:6060/debug/pprof/profile?seconds=15", timeout=60).read()
    open(f"/var/tmp/cpu-{mode}.pb.gz", "wb").write(d)
t = threading.Thread(target=prof); t.start()
time.sleep(1)
print(perf.run_json(perf.run_client(1, "-addr 127.0.0.1:9401 -mode keepalive -conns 4 -n 400000 -label prof")))
t.join()
perf.holder(1, False)
perf.sh("sudo rm -f /etc/systemd/system/xhelix.service.d/50-pprof.conf; sudo systemctl daemon-reload")
