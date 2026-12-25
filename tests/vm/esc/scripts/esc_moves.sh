set -e
T0=$(date +%s)
# 30 caged sleepers in the cagetest slice (as the unprivileged cagetest user)
PIDS=()
for i in $(seq 1 30); do
  sudo systemd-run --quiet --slice=xhelix-cagetest.slice --uid=cagetest --unit=esc-sleep-$i --collect sleep 600
done
sleep 2
for i in $(seq 1 30); do
  PIDS+=($(systemctl show -p MainPID --value esc-sleep-$i))
done
echo "pids: ${PIDS[*]}" | cut -c1-200
n=0
# 20 to a root-level leaf cgroup, 3 to another workload slice, 3 to a second leaf = 26 escapes
sudo mkdir -p /sys/fs/cgroup/escdst
for i in $(seq 0 19); do echo ${PIDS[$i]} | sudo tee /sys/fs/cgroup/escdst/cgroup.procs >/dev/null && n=$((n+1)); done
for i in 20 21 22; do echo ${PIDS[$i]} | sudo tee /sys/fs/cgroup/xhelix.slice/xhelix-flood.slice/cgroup.procs >/dev/null && n=$((n+1)); done
sudo mkdir -p /sys/fs/cgroup/escdst2
for i in 23 24 25; do echo ${PIDS[$i]} | sudo tee /sys/fs/cgroup/escdst2/cgroup.procs >/dev/null && n=$((n+1)); done
echo "escape moves performed: $n"
# 2 controls: a move that stays inside the slice (into a sub cgroup)
sudo mkdir -p /sys/fs/cgroup/xhelix.slice/xhelix-cagetest.slice/subctl
for i in 26 27; do echo ${PIDS[$i]} | sudo tee /sys/fs/cgroup/xhelix.slice/xhelix-cagetest.slice/subctl/cgroup.procs >/dev/null || echo "control move $i refused"; done
sleep 4
echo "--- alerts"
sudo python3 - <<EOF2
import json,collections
c=collections.Counter()
for l in open('/var/log/xhelix/alerts.jsonl'):
    try: a=json.loads(l)
    except: continue
    r=a.get('rule_id','')
    ev=a.get('event',{})
    t=ev.get('time','')
    if r.startswith('workload_'):
        c[r]+=1
print(dict(c))
EOF2
sudo xhelixctl health | head -12
for i in $(seq 1 30); do sudo systemctl stop esc-sleep-$i 2>/dev/null || true; done
sleep 1; sudo rmdir /sys/fs/cgroup/xhelix.slice/xhelix-cagetest.slice/subctl /sys/fs/cgroup/escdst /sys/fs/cgroup/escdst2 2>/dev/null || true
