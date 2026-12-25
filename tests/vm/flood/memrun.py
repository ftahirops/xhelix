#!/usr/bin/env python3
"""Controlled memory test for a denial flood (runs ON the VM, needs XHELIX_PPROF=127.0.0.1:6060).

  memrun.py OUTDIR [floods=3] [flood_gap_s=120] [track_min=60] [track_every_s=300] [n=50000]

Samples (CSV OUTDIR/samples.csv): time, phase, RSS kB, Go HeapInuse/HeapAlloc/HeapIdle/HeapReleased bytes,
NumGC, daemon CPU seconds (utime+stime). Saves a heap profile (inuse) at: before, mid-flood and end of each
flood, and at every tracking sample. Also saves `xhelixctl telemetry health --json` before and after.
"""
import csv, os, re, subprocess, sys, time, urllib.request

out = sys.argv[1]
floods = int(sys.argv[2]) if len(sys.argv) > 2 else 3
gap = int(sys.argv[3]) if len(sys.argv) > 3 else 120
track_min = int(sys.argv[4]) if len(sys.argv) > 4 else 60
every = int(sys.argv[5]) if len(sys.argv) > 5 else 300
n = sys.argv[6] if len(sys.argv) > 6 else "50000"
os.makedirs(out, exist_ok=True)
pid = subprocess.check_output(["pidof", "xhelix"]).split()[0].decode()
tck = os.sysconf("SC_CLK_TCK")
import hashlib
exe_md5 = subprocess.check_output(["sudo", "md5sum", f"/proc/{pid}/exe"], text=True).split()[0]
open(f"{out}/binary.txt", "w").write(f"pid={pid} exe_md5={exe_md5}\n")
print("daemon pid", pid, "exe md5", exe_md5, flush=True)


def rss():
    if not os.path.exists(f"/proc/{pid}"):
        print("INTERRUPTED: the daemon (pid %s) is gone; another user restarted it. Run is invalid." % pid, flush=True)
        os._exit(3)
    for l in open(f"/proc/{pid}/status"):
        if l.startswith("VmRSS"):
            return int(l.split()[1])


def cpu():
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / tck


def heap():
    t = urllib.request.urlopen("http://127.0.0.1:6060/debug/pprof/heap?debug=1", timeout=20).read().decode()
    g = lambda k: int(re.search(r"# %s = (\d+)" % k, t).group(1))
    return g("HeapInuse"), g("HeapAlloc"), g("HeapIdle"), g("HeapReleased"), g("NumGC")


_f = open(f"{out}/samples.csv", "w", buffering=1)
w = csv.writer(_f)
w.writerow(["t", "phase", "rss_kb", "heap_inuse", "heap_alloc", "heap_idle", "heap_released", "numgc", "cpu_s"])
t0 = time.time()


def sample(phase):
    try:
        h = heap()
    except Exception as e:  # keep going; the gap is visible
        h = (0, 0, 0, 0, 0)
    w.writerow([round(time.time() - t0, 1), phase, rss(), *h, round(cpu(), 2)])
    sys.stdout.flush()


def prof(name):
    try:
        d = urllib.request.urlopen("http://127.0.0.1:6060/debug/pprof/heap", timeout=30).read()
        open(f"{out}/heap-{name}.pb.gz", "wb").write(d)
    except Exception as e:
        print("profile failed", name, e)


def health(name):
    r = subprocess.run(["sudo", "xhelixctl", "telemetry", "health", "--json"], capture_output=True, text=True)
    open(f"{out}/health-{name}.json", "w").write(r.stdout)


def flood(i):
    p = subprocess.Popen(["sudo", "xhelixctl", "cage", "run", "dn1", "--", "/usr/local/bin/denyclient", "flood", n],
                         stdout=subprocess.PIPE, text=True)
    import threading
    def cpuprof():
        try:
            d = urllib.request.urlopen("http://127.0.0.1:6060/debug/pprof/profile?seconds=25", timeout=60).read()
            open(f"{out}/cpu-flood{i}.pb.gz", "wb").write(d)
        except Exception as e:
            print("cpu profile failed", e)
    threading.Thread(target=cpuprof, daemon=True).start()
    time.sleep(0.2)
    prof(f"flood{i}-mid")
    while p.poll() is None:
        sample(f"flood{i}")
        time.sleep(1)
    print(p.stdout.read().strip().replace("\n", " "))
    cpu0 = cpu()
    # follow the backlog: 1 s samples for up to 90 s (peak RSS is during the drain)
    for _ in range(90):
        sample(f"drain{i}")
        time.sleep(1)
    prof(f"flood{i}-end")


sample("before")
prof("before")
health("before")
for i in range(1, floods + 1):
    flood(i)
    if i < floods:
        end = time.time() + gap
        while time.time() < end:
            sample(f"gap{i}")
            time.sleep(5)
health("after-floods")
end = time.time() + track_min * 60
k = 0
while time.time() < end:
    sample("track")
    k += 1
    prof(f"track{k:02d}")
    time.sleep(every)
sample("track")
prof("final")
health("final")
print("done")
