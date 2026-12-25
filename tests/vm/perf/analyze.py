#!/usr/bin/env python3
"""analyze.py RESULTS_DIR : median [min-max] tables over the cell-*.json repetitions (runs on the dev box)."""
import glob, json, statistics as st, sys
from collections import defaultdict

d = sys.argv[1]
cells = defaultdict(list)
for f in sorted(glob.glob(f"{d}/cell-*.json")):
    j = json.load(open(f))
    cells[j["mode"]].append(j)
MODES = [m for m in ("baseline", "unscoped", "observe", "observe_rel", "enforce") if m in cells]


def g(j, path):
    for k in path.split("."):
        if j is None:
            return None
        j = j.get(k) if isinstance(j, dict) else None
    return j


def fmt(vals, nd=1):
    vals = [v for v in vals if v is not None]
    if not vals:
        return "-"
    return f"{st.median(vals):.{nd}f} [{min(vals):.{nd}f}-{max(vals):.{nd}f}]"


def med(mode, path):
    v = [g(j, path) for j in cells[mode]]
    v = [x for x in v if x is not None]
    return st.median(v) if v else None


def table(title, rows):
    print(f"\n### {title}\n")
    print("| metric | " + " | ".join(f"{m} (n={len(cells[m])})" for m in MODES) + " |")
    print("|---|" + "---|" * len(MODES))
    for name, path, nd in rows:
        print(f"| {name} | " + " | ".join(fmt([g(j, path) for j in cells[m]], nd) for m in MODES) + " |")


def deltas(title, rows):
    print(f"\n### {title}: median change vs baseline\n")
    print("| metric | " + " | ".join(m for m in MODES if m != "baseline") + " |")
    print("|---|" + "---|" * (len(MODES) - 1))
    for name, path in rows:
        b = med("baseline", path)
        out = []
        for m in MODES:
            if m == "baseline":
                continue
            x = med(m, path)
            out.append("-" if (b in (None, 0) or x is None) else f"{100 * (x - b) / b:+.1f}%")
        print(f"| {name} | " + " | ".join(out) + " |")


if MODES:
    m0 = cells[MODES[0]][0]["meta"]
    print(f"kernel {m0['kernel']}; cpu {m0['cpu']} x{m0['vcpus']}; cgroup {m0['cgroup_fs']} / {m0['cgroup_driver']}; {m0['xhelix_version']}; "
          f"test daemon sha {m0['daemon_exe_sha256']}, release daemon sha {m0['release_exe_sha256']}")
    table("S1 idle (60 s, cold: starts 30 s after daemon start, idle caged process in slice)", [
        ("daemon CPU, % of one CPU", "S1_idle_cold.daemon_cpu_pct_of_one_cpu", 2),
        ("system CPU busy %", "S1_idle_cold.sys_cpu_busy_pct", 2),
        ("daemon RSS peak MB (kB/1024 below)", "S1_idle_cold.daemon_rss_kb_peak", 0),
        ("MemAvailable kB at end", "S1_idle_cold.mem_available_kb", 0)])
    table("S2 steady throughput (4 keep-alive conns, 500000 requests, warm)", [
        ("requests/s", "S2_steady.result.rps", 0),
        ("p50 us", "S2_steady.result.p50_us", 0), ("p95 us", "S2_steady.result.p95_us", 0), ("p99 us", "S2_steady.result.p99_us", 0),
        ("failures", "S2_steady.result.fail", 0),
        ("daemon CPU s", "S2_steady.daemon_cpu_s", 1), ("system CPU busy %", "S2_steady.sys_cpu_busy_pct", 1),
        ("daemon RSS peak kB", "S2_steady.daemon_rss_kb_peak", 0)])
    table("S3 connection churn (8 workers, new TCP connection per request, 60 s, warm)", [
        ("requests/s", "S3_churn.result.rps", 0), ("ok requests", "S3_churn.result.ok", 0), ("failures", "S3_churn.result.fail", 0),
        ("request p50 us", "S3_churn.result.p50_us", 0), ("request p99 us", "S3_churn.result.p99_us", 0),
        ("connect p50 us", "S3_churn.result.connect_p50_us", 0), ("connect p99 us", "S3_churn.result.connect_p99_us", 0),
        ("daemon CPU s (60 s)", "S3_churn.daemon_cpu_s", 1), ("daemon CPU % of one CPU", "S3_churn.daemon_cpu_pct_of_one_cpu", 1),
        ("system CPU busy %", "S3_churn.sys_cpu_busy_pct", 1), ("daemon RSS peak kB", "S3_churn.daemon_rss_kb_peak", 0)])
    deltas("S2/S3", [("S2 rps", "S2_steady.result.rps"), ("S2 p50", "S2_steady.result.p50_us"), ("S2 p95", "S2_steady.result.p95_us"),
                     ("S2 p99", "S2_steady.result.p99_us"), ("S3 rps", "S3_churn.result.rps"), ("S3 request p99", "S3_churn.result.p99_us"),
                     ("S3 connect p99", "S3_churn.result.connect_p99_us"), ("S1 system CPU busy", "S1_idle_cold.sys_cpu_busy_pct")])
    table("BPF memory (whole host, bpftool; baseline includes systemd's own programs)", [
        ("maps: count", "bpf_after.map.count", 0), ("maps: bytes_memlock", "bpf_after.map.bytes_memlock", 0),
        ("progs: count", "bpf_after.prog.count", 0), ("progs: bytes_memlock", "bpf_after.prog.bytes_memlock", 0)])
    table("Deny control (20 connects to a port in NO policy)", [("failed of 20", "control_denied_port.fail", 0)])
    print("\n### Loss / drop / throttle counters (delta during the window; every repetition)\n")
    for m in MODES:
        for j in cells[m]:
            for sc in ("S1_idle_cold", "S2_steady", "S3_churn"):
                ld = g(j, sc + ".loss_delta")
                if ld:
                    print(f"- {m} r{j['rep']} {sc}: " + ", ".join(f"{k}={v}" for k, v in sorted(ld.items())))


# ---- S1 warm idle (idle-*.json)
idl = defaultdict(list)
for f in sorted(glob.glob(f"{d}/idle-*.json")):
    j = json.load(open(f))
    idl[j["mode"]].append(j["S1_idle_warm"])
if idl:
    print("\n### S1 warm idle (settle 120 s, then 60 s; idle caged process)\n")
    print("| metric | " + " | ".join(f"{m} (n={len(v)})" for m, v in idl.items()) + " |")
    print("|---|" + "---|" * len(idl))
    for name, key, nd in (("daemon CPU, % of one CPU", "daemon_cpu_pct_of_one_cpu", 2), ("system CPU busy %", "sys_cpu_busy_pct", 2), ("daemon RSS peak kB", "daemon_rss_kb_peak", 0)):
        print(f"| {name} | " + " | ".join(fmt([x.get(key) for x in v], nd) for v in idl.values()) + " |")

# ---- S4 (s4-*.json, possibly under rep*/ subdirs)
s4 = defaultdict(list)
for f in sorted(glob.glob(f"{d}/**/s4-*.json", recursive=True)):
    j = json.load(open(f))
    s4[(j["mode"], j["N"])].append(j)
if s4:
    print("\n### S4 simultaneous caged workloads (each: churn 10 conn/s for 40 s)\n")
    print("| mode | N | reps | armed | arm total s | daemon RSS after start kB | daemon RSS peak kB | daemon CPU s | MemAvailable min kB | requests ok | failed | clients reporting |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for (m, n), v in sorted(s4.items()):
        r = lambda f: fmt([f(x) for x in v], 0)
        print(f"| {m} | {n} | {len(v)} | {r(lambda x: x['armed'])} | {fmt([x.get('arm_s_total') for x in v], 1)} | {r(lambda x: x['daemon_rss_kb_after_start'])} | "
              f"{r(lambda x: x['run'].get('daemon_rss_kb_peak'))} | {fmt([x['run'].get('daemon_cpu_s') for x in v], 1)} | {r(lambda x: x['run']['result']['mem_available_min_kb'])} | "
              f"{r(lambda x: x['requests_ok'])} | {r(lambda x: x['requests_fail'])} | {r(lambda x: x['clients_reporting'])} |")
    print("\nS4 loss (delta during each run; kernel = sum of per-workload ebpf scope Lost; one row per run)\n")
    print("| mode | N | run | kernel events lost | rules:eval lost | admission throttled | cage_relay dropped_watches |")
    print("|---|---|---|---|---|---|---|")
    import re
    for (m, n), v in sorted(s4.items()):
        for i, x in enumerate(v):
            ld = x["run"].get("loss_delta") or {}
            k = sum(val for kk, val in ld.items() if re.search(r"scope_workloads\[\d+\]\.Lost$", kk))
            t = sum(val for kk, val in ld.items() if kk.endswith(".throttled"))
            print(f"| {m} | {n} | r{i + 1} | {k} | {ld.get('sources[rules:eval].delta_lost', 0)} | {t} | {ld.get('cage_relay.dropped_watches', 0)} |")

# ---- S5
for f in sorted(glob.glob(f"{d}/s5-*.json")):
    j = json.load(open(f))
    print(f"\n### S5 {j['mode']}: A(loopback churn) ok={j['A'].get('ok')} fail={j['A'].get('fail')} {j['A'].get('error_kinds')}; "
          f"B(example.com:443 connect) ok={j['B'].get('ok')} fail={j['B'].get('fail')} {j['B'].get('error_kinds')}; loss={j['window'].get('loss_delta')}")
    print("dns status after:", j["dns_status_after"][:700])
