import sys, time, subprocess
sys.path.insert(0, "/opt/perf")
import perf
perf.switch_mode("baseline")
time.sleep(5)
perf.holder(1, True)
print("no sniffer :", perf.run_json(perf.run_client(1, "-addr 127.0.0.1:9401 -mode keepalive -conns 4 -n 500000 -label nosniff")))
p = subprocess.Popen(["sudo", "tcpdump", "-i", "any", "-s", "128", "-U", "-w", "/dev/null"], stderr=subprocess.DEVNULL)
time.sleep(3)
print("tcpdump -i any:", perf.run_json(perf.run_client(1, "-addr 127.0.0.1:9401 -mode keepalive -conns 4 -n 500000 -label sniff")))
subprocess.run(["sudo", "pkill", "tcpdump"])
perf.holder(1, False)
