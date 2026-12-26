#!/usr/bin/env python3
"""Cage performance harness (runs ON the perf VM as the ubuntu user; uses sudo).

  perf.py cell MODE REP [OUTDIR]     one configuration cell: S1 idle 60s, S2 steady, S3 churn 60s, deny control
  perf.py s4 MODE N [OUTDIR]         N simultaneous caged workloads (perf1..perfN must be registered, daemon restarted)
  perf.py s5 [OUTDIR]                DNS-named allow with a forced refresh/rotation
  perf.py meta                       print kernel/CPU/cgroup facts

MODE: baseline (no daemon) | unscoped (daemon running, app NOT a registered workload) | observe (daemon, scoped collection, workload registered, cage NOT armed)
      | enforce (daemon + cage armed from a hand-sealed policy) | observe_rel (observe with the RELEASE binary)
Every client runs the same way in every mode: systemd-run into /xhelix.slice/xhelix-perfN.slice as user perfu.
"""
import json, os, re, subprocess, sys, threading, time

APP = "/opt/perf/perfapp"
ADDR = "127.0.0.1:9401"       # allowed by every policy
ADDR_DENIED = "127.0.0.1:9402"  # served by the same backend, NOT in any policy
S2_N = int(os.environ.get("PERF_S2_N", 500000))
S3_SECS = int(os.environ.get("PERF_S3_SECS", 60))
S1_SECS = int(os.environ.get("PERF_S1_SECS", 60))
SETTLE = int(os.environ.get("PERF_SETTLE", 30))
TCK = os.sysconf("SC_CLK_TCK")


def sh(cmd, check=False, timeout=300):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: rc={r.returncode} {r.stderr.strip()[:300]}")
    return r


def daemon_pid():
    r = sh("systemctl show -p MainPID --value xhelix")
    p = r.stdout.strip()
    return int(p) if p and p != "0" else None


def pid_cpu_s(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / TCK


def pid_rss_kb(pid):
    for l in open(f"/proc/{pid}/status"):
        if l.startswith("VmRSS"):
            return int(l.split()[1])


def sys_cpu():
    v = [int(x) for x in open("/proc/stat").readline().split()[1:]]
    total = sum(v[:8])
    idle = v[3] + v[4]
    return total - idle, total


def memavail_kb():
    for l in open("/proc/meminfo"):
        if l.startswith("MemAvailable"):
            return int(l.split()[1])


def meta():
    cpu = [l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")][0]
    return {"kernel": os.uname().release, "cpu": cpu, "vcpus": os.cpu_count(),
            "mem_total_kb": int(open("/proc/meminfo").readline().split()[1]),
            "cgroup_fs": sh("stat -fc %T /sys/fs/cgroup").stdout.strip(),
            "cgroup_driver": "systemd (cgroup v2, transient units via systemd-run)",
            "xhelix_version": sh("xhelix version | head -1").stdout.strip(),
            "daemon_exe_sha256": (sh("sha256sum /usr/local/bin/xhelix").stdout.split() or ["?"])[0][:16],
            "release_exe_sha256": (sh("sha256sum /usr/local/bin/xhelix.release").stdout.split() or ["?"])[0][:16],
            "scope": sh("grep -n 'scope:' /etc/xhelix/xhelix.yaml").stdout.strip(),
            "date": time.strftime("%F %T")}


# ---------------------------------------------------------------- BPF memory
def bpf_stats():
    out = {}
    for kind in ("map", "prog"):
        r = sh(f"sudo bpftool -j {kind} show")
        try:
            items = json.loads(r.stdout)
        except Exception:
            out[kind] = {"error": r.stderr[:100]}
            continue
        out[kind] = {"count": len(items), "bytes_memlock": sum(i.get("bytes_memlock", 0) for i in items)}
        if kind == "prog":
            out[kind]["bytes_jited"] = sum(i.get("bytes_jited", 0) for i in items)
    return out


# ---------------------------------------------------------------- health loss counters
LOSSY = re.compile(r"lost|drop|loss|reject|throttl|evict|overflow|skipped|denied|degraded", re.I)


def flat(o, path="", out=None):
    out = {} if out is None else out
    if isinstance(o, dict):
        for k, v in o.items():
            flat(v, f"{path}.{k}" if path else k, out)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            key = (v.get("name") or v.get("workload") or v.get("group") or str(i)) if isinstance(v, dict) else str(i)
            flat(v, f"{path}[{key}]", out)
    elif isinstance(o, (int, float)) and not isinstance(o, bool):
        out[path] = o
    return out


def health():
    r = sh("sudo xhelixctl telemetry health --json", timeout=60)
    try:
        return flat(json.loads(r.stdout))
    except Exception:
        return {}


def health_delta(a, b):
    d = {}
    for k, v in b.items():
        if LOSSY.search(k) and "per_second" not in k and "fraction" not in k:
            x = v - a.get(k, 0)
            if x:
                d[k] = x
    return d


def cage_status(name):
    r = sh(f"sudo xhelixctl cage status --json", timeout=60)
    try:
        j = json.loads(r.stdout)
    except Exception:
        return None
    return j


# ---------------------------------------------------------------- daemon / cage control
def daemon_wait_ready(t=120):
    end = time.time() + t
    while time.time() < end:
        if sh("sudo xhelixctl health >/dev/null 2>&1").returncode == 0:
            return True
        time.sleep(2)
    return False


def holder(i, on):
    u = f"perf-holder-{i}"
    if on:
        sh(f"sudo systemd-run --quiet --collect --unit={u} --slice=xhelix-perf{i}.slice --uid=perfu --gid=perfu /bin/sleep 100000")
    else:
        sh(f"sudo systemctl stop {u}.service")


def run_client(i, args, wait=True, outfile=None):
    prop = f"--property=StandardOutput=file:{outfile}" if outfile else ""
    base = (f"sudo systemd-run --quiet --collect --slice=xhelix-perf{i}.slice --uid=perfu --gid=perfu "
            f"--property=Description='perf client {i}' {prop} ")
    if wait and not outfile:
        base += "--pipe --wait "
    return base + f"-- {APP} client {args}"


def disarm_all(names):
    for n in names:
        sh(f"sudo xhelixctl cage remove {n}")


def switch_mode(mode, nworkloads=1):
    names = [f"perf{i}" for i in range(1, nworkloads + 1)]
    for i in range(1, nworkloads + 1):
        holder(i, False)
    if daemon_pid():
        disarm_all(names)  # a receipt would make the next daemon start re-arm the cage
    sh("sudo systemctl stop xhelix")
    time.sleep(2)
    aside = "/etc/xhelix/workloads.d.pre-perf/perf1.yaml.aside"
    if os.path.exists("/etc/xhelix/workloads.d/perf1.yaml") is False and sh(f"sudo test -e {aside}").returncode == 0:
        sh(f"sudo mv {aside} /etc/xhelix/workloads.d/perf1.yaml")  # restore after an unscoped run
    if mode == "unscoped":  # daemon running, the app is NOT a registered workload: kernel probes loaded, no events collected
        sh(f"sudo mv /etc/xhelix/workloads.d/perf1.yaml {aside}")
    if mode == "baseline":
        pass
    else:
        exe = "/usr/local/bin/xhelix.release" if mode == "observe_rel" else "/usr/local/bin/xhelix"
        exe = os.environ.get("PERF_EXE", exe)  # DPIB: compare daemon builds (old/new DPI reader)
        cfgp = os.environ.get("PERF_CFG", "/etc/xhelix/xhelix.yaml")  # DPIB: alternate config (sensors.dpi.enabled=false)
        d = "/etc/systemd/system/xhelix.service.d/40-exe.conf"
        sh(f"printf '[Service]\\nExecStart=\\nExecStart={exe} run --config {cfgp}\\n' | sudo tee {d} >/dev/null && sudo systemctl daemon-reload")
        sh("sudo systemctl start xhelix", check=True)
        if not daemon_wait_ready():
            raise RuntimeError("daemon not ready")
    for i in range(1, nworkloads + 1):
        sh(f"sudo systemctl start xhelix-perf{i}.slice")
    if mode == "enforce":
        for n in names:
            r = sh(f"sudo xhelixctl cage add {n}", timeout=120)
            if r.returncode:
                raise RuntimeError(f"cage add {n}: {r.stdout.strip()} {r.stderr.strip()}")
    return daemon_pid()


# ---------------------------------------------------------------- measurement wrapper
class Window:
    """Samples daemon RSS once a second and brackets CPU / health / memory around fn()."""

    def __init__(self, pid):
        self.pid = pid
        self.rss = []
        self.stop = False

    def _loop(self):
        while not self.stop:
            try:
                if self.pid:
                    self.rss.append(pid_rss_kb(self.pid))
            except Exception:
                pass
            time.sleep(1)

    def run(self, fn):
        pid = self.pid
        h0 = health() if pid else {}
        c0 = pid_cpu_s(pid) if pid else None
        b0, t0 = sys_cpu()
        w0 = time.time()
        th = threading.Thread(target=self._loop, daemon=True)
        th.start()
        res = fn()
        self.stop = True
        th.join()
        wall = time.time() - w0
        b1, t1 = sys_cpu()
        out = {"wall_s": round(wall, 2), "sys_cpu_busy_pct": round(100 * (b1 - b0) / max(1, t1 - t0), 2),
               "sys_cpu_busy_s": round((b1 - b0) / TCK, 2), "result": res}
        if pid:
            out["daemon_cpu_s"] = round(pid_cpu_s(pid) - c0, 2)
            out["daemon_cpu_pct_of_one_cpu"] = round(100 * out["daemon_cpu_s"] / wall, 2)
            r = [x for x in self.rss if x]
            out["daemon_rss_kb_peak"] = max(r) if r else None
            out["daemon_rss_kb_end"] = r[-1] if r else None
            out["loss_delta"] = health_delta(h0, health())
        out["mem_available_kb"] = memavail_kb()
        return out


def run_json(cmd, timeout=400):
    r = sh(cmd, timeout=timeout)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        return {"error": (r.stdout + r.stderr)[-300:], "rc": r.returncode}


def cell(mode, rep, outdir):
    os.makedirs(outdir, exist_ok=True)
    rec = {"mode": mode, "rep": rep, "meta": meta(), "started": time.strftime("%F %T")}
    pid = switch_mode(mode)
    rec["daemon_pid"] = pid
    time.sleep(SETTLE)  # "cold": first measurement 30 s after daemon start; S2/S3 follow in the same daemon life (warm)
    holder(1, True)
    rec["bpf_before"] = bpf_stats()
    w = Window(pid)
    rec["S1_idle_cold"] = w.run(lambda: time.sleep(S1_SECS))
    w = Window(pid)
    rec["S2_steady"] = w.run(lambda: run_json(run_client(1, f"-addr {ADDR} -mode keepalive -conns 4 -n {S2_N} -label S2")))
    w = Window(pid)
    rec["S3_churn"] = w.run(lambda: run_json(run_client(1, f"-addr {ADDR} -mode churn -conns 8 -dur {S3_SECS}s -label S3"), timeout=S3_SECS + 120))
    # deny control: the same client to a port that is in NO policy. Must fail ONLY when enforced.
    rec["control_denied_port"] = run_json(run_client(1, f"-addr {ADDR_DENIED} -mode churn -conns 1 -n 20 -label control"))
    rec["bpf_after"] = bpf_stats()
    if mode == "enforce":
        rec["cage_status"] = cage_status("perf1")
    rec["cage_state_text"] = sh("sudo xhelixctl cage status 2>&1 | head -4").stdout if pid else ""
    holder(1, False)
    rec["finished"] = time.strftime("%F %T")
    path = f"{outdir}/cell-{mode}-r{rep}.json"
    json.dump(rec, open(path, "w"), indent=1)
    print("wrote", path, flush=True)


def idle(mode, settle, rep, outdir):
    """S1 warm: idle caged process, measured after a long settle (the 30 s cold idle includes start-up scans)."""
    os.makedirs(outdir, exist_ok=True)
    rec = {"scenario": "S1_warm", "mode": mode, "rep": rep, "settle_s": settle, "meta": meta()}
    pid = switch_mode(mode)
    time.sleep(settle)
    holder(1, True)
    rec["S1_idle_warm"] = Window(pid).run(lambda: time.sleep(S1_SECS))
    rec["bpf"] = bpf_stats()
    holder(1, False)
    path = f"{outdir}/idle-{mode}-r{rep}.json"
    json.dump(rec, open(path, "w"), indent=1)
    print("wrote", path, flush=True)


# ---------------------------------------------------------------- S4
def s4(mode, n, outdir, secs=40, rate=10):
    os.makedirs(outdir, exist_ok=True)
    names = [f"perf{i}" for i in range(1, n + 1)]
    rec = {"scenario": "S4", "mode": mode, "N": n, "rate_per_workload": rate, "secs": secs, "meta": meta()}
    rec["mem_available_start_kb"] = memavail_kb()
    pid = None
    # switch_mode arms ALL n (enforce): time it by hand to record per-arm cost and the first failure
    for i in range(1, n + 1):
        holder(i, False)
    if daemon_pid():
        disarm_all(names)
    sh("sudo systemctl stop xhelix")
    time.sleep(2)
    if mode != "baseline":
        sh("sudo systemctl start xhelix", check=True)
        daemon_wait_ready()
        pid = daemon_pid()
    rec["daemon_pid"] = pid
    time.sleep(SETTLE)
    rec["daemon_rss_kb_after_start"] = pid_rss_kb(pid) if pid else None
    rec["bpf_before_arm"] = bpf_stats()
    for i in range(1, n + 1):
        sh(f"sudo systemctl start xhelix-perf{i}.slice")
    arm_times, arm_fail = [], None
    if mode == "enforce":
        for nm in names:
            t = time.time()
            r = sh(f"sudo xhelixctl cage add {nm}", timeout=120)
            arm_times.append(round(time.time() - t, 3))
            if r.returncode:
                arm_fail = {"workload": nm, "armed_ok": len(arm_times) - 1, "out": (r.stdout + r.stderr).strip()[-400:]}
                break
        rec["arm_s_total"] = round(sum(arm_times), 2)
        rec["arm_s_max"] = max(arm_times) if arm_times else None
        rec["arm_failure"] = arm_fail
    armed = len(names) if not arm_fail else arm_fail["armed_ok"]
    rec["armed"] = armed if mode == "enforce" else 0
    rec["bpf_after_arm"] = bpf_stats()
    rec["daemon_rss_kb_after_arm"] = pid_rss_kb(pid) if pid else None
    run_names = names[:armed] if mode == "enforce" else names
    active = int(os.environ.get("PERF_S4_ACTIVE", 0))  # >0: arm all N but run clients in only the first K (registry-limit probe)
    if active:
        run_names = run_names[:active]
    rec["clients_started"] = len(run_names)
    os.makedirs("/var/tmp/perf-s4", exist_ok=True)
    sh("sudo rm -f /var/tmp/perf-s4/*.json")
    sh("sudo chmod 777 /var/tmp/perf-s4")

    def launch():
        fails = []
        for idx, nm in enumerate(run_names, 1):
            r = sh(run_client(idx, f"-addr {ADDR} -mode churn -conns 1 -rate {rate} -dur {secs}s -label {nm}", wait=False,
                              outfile=f"/var/tmp/perf-s4/{nm}.json"))
            if r.returncode:
                fails.append({"workload": nm, "err": (r.stdout + r.stderr).strip()[-200:]})
        end = time.time() + secs + 60
        mem_min = memavail_kb()
        while time.time() < end:
            mem_min = min(mem_min, memavail_kb())
            if sh("pgrep -f 'perfapp clien[t]' >/dev/null").returncode != 0:
                break
            time.sleep(2)
        return {"launch_failures": fails, "mem_available_min_kb": mem_min}

    w = Window(pid)
    rec["run"] = w.run(launch)
    ok = fail = 0
    done = 0
    kinds = {}
    p99 = []
    for nm in run_names:
        try:
            j = json.loads(open(f"/var/tmp/perf-s4/{nm}.json").read().strip().splitlines()[-1])
            ok += j["ok"]; fail += j["fail"]; done += 1; p99.append(j["p99_us"])
            for k, v in (j.get("error_kinds") or {}).items():
                kinds[k] = kinds.get(k, 0) + v
        except Exception:
            pass
    rec["clients_reporting"] = done
    rec["requests_ok"], rec["requests_fail"], rec["error_kinds"] = ok, fail, kinds
    p99.sort()
    rec["client_p99_us_median"] = p99[len(p99) // 2] if p99 else None
    rec["client_p99_us_max"] = p99[-1] if p99 else None
    rec["bpf_end"] = bpf_stats()
    rec["daemon_rss_kb_end"] = pid_rss_kb(pid) if pid else None
    rec["daemon_alive"] = bool(pid and os.path.exists(f"/proc/{pid}"))
    rec["mem_available_end_kb"] = memavail_kb()
    if mode == "enforce":
        rec["cage_status_text_head"] = sh("sudo xhelixctl cage status 2>&1 | head -3").stdout
        disarm_all(names[:armed + (1 if arm_fail else 0)])
    path = f"{outdir}/s4-{mode}-N{n}.json"
    json.dump(rec, open(path, "w"), indent=1)
    print("wrote", path, flush=True)


# ---------------------------------------------------------------- S5
def s5(mode, outdir, secs=150):
    """DNS-signed name under refresh: policy = loopback backend + name example.com:443 (public addresses only: the
    refresher refuses loopback/private answers, so a loopback 'rotation' is impossible). The daemon refreshes every 60 s
    and on arm. Client A (churn to the loopback backend, ~400/s) must not fail while the allow set is replaced; client B
    dials example.com:443 at ~10/s (control: same run in observe mode = internet/DNS failures not caused by the cage)."""
    os.makedirs(outdir, exist_ok=True)
    rec = {"scenario": "S5", "mode": mode, "secs": secs, "meta": meta()}
    sh("sudo mkpolicy /var/lib/xhelix/vm-policies perf1 2 127.0.0.1:9401/tcp 127.0.0.53:53/udp 127.0.0.53:53/tcp name:example.com:443/tcp", check=True)  # the workload must be allowed to ask the local stub resolver, or it cannot resolve the name at all
    sh("grep -q dns_refresh /etc/xhelix/xhelix.yaml || printf '\ncage:\n  dns_refresh: true\n' | sudo tee -a /etc/xhelix/xhelix.yaml >/dev/null")
    pid = switch_mode(mode)
    time.sleep(SETTLE)
    d0 = sh("sudo xhelixctl cage dns status --json").stdout
    holder(1, True)
    os.makedirs("/var/tmp/perf-s5", exist_ok=True)
    sh("sudo chmod 777 /var/tmp/perf-s5; sudo rm -f /var/tmp/perf-s5/*.json")
    a = run_client(1, f"-addr {ADDR} -mode churn -conns 2 -rate 400 -dur {secs}s -label A", wait=False, outfile="/var/tmp/perf-s5/A.json")
    b = run_client(1, f"-addr example.com:443 -mode connect -conns 1 -rate 10 -dur {secs}s -label B", wait=False, outfile="/var/tmp/perf-s5/B.json")
    w = Window(pid)

    def go():
        sh(a); sh(b)
        time.sleep(secs + 8)
        return None
    rec["window"] = w.run(go)
    for k in ("A", "B"):
        try:
            rec[k] = json.loads(open(f"/var/tmp/perf-s5/{k}.json").read().strip().splitlines()[-1])
        except Exception as e:
            rec[k] = {"error": str(e)}
    rec["dns_status_before"] = d0[:600]
    rec["dns_status_after"] = sh("sudo xhelixctl cage dns status --json").stdout[:1200]
    holder(1, False)
    sh("sudo mkpolicy /var/lib/xhelix/vm-policies perf1 1 127.0.0.1:9401/tcp")
    path = f"{outdir}/s5-{mode}.json"
    json.dump(rec, open(path, "w"), indent=1)
    print("wrote", path, flush=True)


if __name__ == "__main__":
    c = sys.argv[1]
    if c == "meta":
        print(json.dumps(meta(), indent=1))
    elif c == "cell":
        cell(sys.argv[2], int(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else "/var/tmp/perf-results")
    elif c == "idle":
        idle(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5] if len(sys.argv) > 5 else "/var/tmp/perf-results")
    elif c == "s4":
        s4(sys.argv[2], int(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else "/var/tmp/perf-results")
    elif c == "s5":
        s5(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "/var/tmp/perf-results")
    else:
        sys.exit("unknown command")
