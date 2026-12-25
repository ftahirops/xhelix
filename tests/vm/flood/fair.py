#!/usr/bin/env python3
"""Fairness test (runs ON the VM; b1,b2,b3 benign workloads and dn1 must be armed and running).

One flood of N denied connects from dn1 while the benign workloads b1..b3 keep connecting AND are restarted
every few seconds (new processes need new beacon tracks, the case a full track table would starve).
Prints, per workload: kernel events emitted/lost, fair-queue admitted/dispatched/max wait, beacon track
admission (attempts/rejected/tracks) and baseline features lost by profile; the benign rows must show 0 loss.
"""
import json, subprocess, sys, time

n = sys.argv[1] if len(sys.argv) > 1 else "50000"
dur = int(sys.argv[2]) if len(sys.argv) > 2 else 45


def health():
    r = subprocess.run(["sudo", "xhelixctl", "telemetry", "health", "--json"], capture_output=True, text=True)
    return json.loads(r.stdout)


def kernel(h):
    out = {}
    for s in h.get("sensor_coverage", []):
        for w in (s.get("scope_workloads") or []):
            out[w.get("name") or w.get("workload") or str(w)] = w
    return out


def snap():
    h = health()
    return {"kernel": kernel(h), "adm": {a["workload"]: a for a in h.get("workload_admission", [])},
            "beacon": {g["group"]: g for g in (h.get("beacon") or {}).get("groups", [])},
            "base": h.get("baseline_dropped_by_profile", {}), "h": h}


a = snap()
fl = subprocess.Popen(["sudo", "xhelixctl", "cage", "run", "dn1", "--", "/usr/local/bin/denyclient", "flood", n], stdout=subprocess.PIPE, text=True)
t0 = time.time()
while time.time() - t0 < dur:
    for u in ("b1", "b2", "b3"):
        subprocess.run(["sudo", "systemctl", "restart", u], capture_output=True)
    time.sleep(3)
print(fl.communicate()[0].strip().replace("\n", " "))
time.sleep(20)
b = snap()
print("kernel scope_workloads (raw):", json.dumps(b["kernel"], sort_keys=True)[:1500])
print("%-6s %10s %10s %10s %10s %12s" % ("wl", "adm", "disp", "maxwait_s", "throttled", "beacon att/rej/trk"))
for w in ("b1", "b2", "b3", "dn1"):
    x, y = a["adm"].get(w, {}), b["adm"].get(w, {})
    g = b["beacon"].get(w, {})
    print("%-6s %10d %10d %10.2f %10d %12s" % (w, y.get("admitted", 0) - x.get("admitted", 0), y.get("dispatched", 0) - x.get("dispatched", 0),
          y.get("max_wait_ns", 0) / 1e9, y.get("throttled", 0) - x.get("throttled", 0),
          "%s/%s/%s" % (g.get("attempts", 0), g.get("rejected", 0), g.get("tracks", 0))))
print("baseline features lost by profile (cumulative):", json.dumps(b["base"], sort_keys=True))
print("beacon groups (cumulative):", json.dumps(b["h"].get("beacon", {}).get("groups"), sort_keys=True)[:800])
print("rule_eval:", json.dumps(b["h"].get("rule_eval"), sort_keys=True)[:600])
src = {s["name"]: s for s in b["h"].get("sources", [])}
for k in ("sensor:ebpf", "baseline:features", "detector:beacon-tracks", "rules:eval"):
    print(k, json.dumps(src.get(k), sort_keys=True)[:300])
