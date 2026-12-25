set -e
# Review bypass 2: a workload with more processes than one scan covers
# (MaxPIDs 2048) must not hide the donor pid. 2300 sleepers + one donor holder.
cat > /tmp/tr_spawn.py <<'EOF'
import subprocess,time,socket,os,array
kids=[subprocess.Popen(['/bin/sleep','200']) for _ in range(2300)]
p='/tmp/trfd.sock'
if os.path.exists(p): os.unlink(p)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); os.chmod(p,0o777); s.listen(1)
c,_=s.accept()
fds=array.array('i')
msg,anc,fl,ad=c.recvmsg(16,socket.CMSG_LEN(4))
for lv,t,d in anc:
    if t==socket.SCM_RIGHTS: fds.frombytes(d[:4])
keep=socket.socket(fileno=fds[0])
# hand the socket to a CHILD that is not the first 2048 pids: fork many more, the last holds it
pid=os.fork()
if pid==0:
    time.sleep(100); os._exit(0)
keep.close()  # only the late child (highest pid, last in the list) holds the socket
print('HOLDING',flush=True)
time.sleep(60)
EOF
cat > /tmp/tr_donor.py <<'EOF'
import socket,array,time
t=socket.create_connection(('192.168.168.154',7777))
for i in range(300):
    try:
        u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); u.connect('/tmp/trfd.sock'); break
    except Exception: time.sleep(0.2)
u.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[t.fileno()]))])
time.sleep(60)
EOF
sudo systemctl stop trl trspawn trdonor 2>/dev/null || true
sudo systemd-run --quiet --unit=trl --collect python3 /tmp/lp_listener.py
sudo systemd-run --quiet --unit=trspawn --slice=xhelix-cagetest.slice --uid=cagetest -p TasksMax=infinity --collect python3 -u /tmp/tr_spawn.py
sleep 8
sudo systemd-run --quiet --unit=trdonor --collect python3 /tmp/tr_donor.py
echo "pids in slice: $(cat /sys/fs/cgroup/xhelix.slice/xhelix-cagetest.slice/*/cgroup.procs | wc -l)"
sleep 30
echo "--- alerts / logs"
sudo python3 - <<'EOF2'
import json
for l in open('/var/log/xhelix/alerts.jsonl'):
    if 'workload_socket_not_in_policy' in l or 'workload_fdscan_truncated' in l:
        a=json.loads(l); t=a['event']['tags']
        print(a['event']['time'][11:19], a['rule_id'], t.get('cage_workload'), t.get('fd_remote'))
EOF2
sudo journalctl -u xhelix --no-pager --since "-60s" | grep -i "fd scan truncated" | tail -2
sudo systemctl stop trspawn trdonor trl 2>/dev/null || true
