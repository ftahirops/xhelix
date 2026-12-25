#!/usr/bin/env python3
"""lossreport.py health.json : per-workload kernel loss, fair-queue wait, loss sources (from telemetry health --json)."""
import json, sys

d = json.load(open(sys.argv[1]))
for s in d.get("sensor_coverage", []):
    for w in (s.get("scope_workloads") or []):
        print("kernel", json.dumps(w, sort_keys=True))
for a in d.get("workload_admission", []):
    print("queue  %-8s admitted=%d dispatched=%d max_wait_s=%.2f max_queued=%d throttled=%d" % (a["workload"], a["admitted"], a["dispatched"], a["max_wait_ns"] / 1e9, a["max_queued"], a["throttled"]))
for x in d.get("sources", []):
    if x["name"] in ("sensor:ebpf", "baseline:features", "detector:beacon-tracks", "rules:eval", "store:hot"):
        print("source", json.dumps(x, sort_keys=True)[:260])
print("beacon groups", json.dumps((d.get("beacon") or {}).get("groups"), sort_keys=True)[:600])
print("baseline_dropped_by_profile", json.dumps(d.get("baseline_dropped_by_profile"), sort_keys=True))
print("rule_eval", json.dumps(d.get("rule_eval"), sort_keys=True)[:400])
