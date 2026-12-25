date +%T
echo "== crontab install from inside app6's cage (non-root)"
sudo systemd-run --quiet --wait --pipe --collect --slice=xhelix-app6.slice -p User=app6 /bin/bash -c 'echo "* * * * * /bin/true" | crontab - ; echo crontab_rc=$?; crontab -l; crontab -r'
sleep 4
echo "== root process inside the slice moves itself out"
sudo systemd-run --quiet --wait --pipe --collect --slice=xhelix-app6.slice /bin/bash -c 'cat /proc/self/cgroup; echo $$ > /sys/fs/cgroup/system.slice/cgroup.procs; echo move_rc=$?; cat /proc/self/cgroup; sleep 2'
sleep 6
sudo python3 - <<'PY'
import json
for l in open('/var/log/xhelix/alerts.jsonl'):
    try: a = json.loads(l)
    except Exception: continue
    ev = a.get('event', {}); t = ev.get('tags', {})
    if ev.get('time', '') < '2026-12-25T08:50': continue
    if a.get('rule_id') in ('workload_installs_scheduled_job', 'workload_left_cage_slice', 'workload_cgroup_move_unverified', 'workload_runs_as_root'):
        print(ev.get('time'), a.get('rule_id'), a.get('severity'), {x: t.get(x) for x in ('cage_workload', 'persist_via', 'from_slice', 'to_cgroup', 'src_workload') if t.get(x)}, ev.get('comm'))
PY
sudo xhelixctl health | grep -v "^OK"
