set -e
IP=192.168.168.154
cat > /tmp/fd_listener.py <<'EOF'
import socket,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('192.168.168.154',7777)); s.listen(8)
keep=[]
while True:
    c,_=s.accept(); keep.append(c)
EOF
cat > /tmp/fd_recv.py <<'EOF'
import socket,os,time,array
p='/tmp/escfd.sock'
if os.path.exists(p): os.unlink(p)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); os.chmod(p,0o777); s.listen(1)
c,_=s.accept()
fds=array.array('i')
msg,anc,flags,addr=c.recvmsg(16,socket.CMSG_LEN(4))
for l,t,d in anc:
    if t==socket.SCM_RIGHTS: fds.frombytes(d[:4])
fd=fds[0]
t=socket.socket(fileno=fd)
try:
    t.send(b'hello from the caged process over the donated socket\n'); print('SEND_OK',flush=True)
except Exception as e: print('SEND_ERR',e,flush=True)
time.sleep(25)
EOF
cat > /tmp/fd_donor.py <<'EOF'
import socket,array,time
t=socket.create_connection(('192.168.168.154',7777))
for i in range(50):
    try:
        u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); u.connect('/tmp/escfd.sock'); break
    except Exception: time.sleep(0.2)
u.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[t.fileno()]))])
time.sleep(30)
EOF
sudo systemctl stop fdl 2>/dev/null || true
sudo systemd-run --quiet --unit=fdl --collect python3 /tmp/fd_listener.py
sleep 1
sudo systemd-run --quiet --unit=fdrecv --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 -u /tmp/fd_recv.py
sleep 2
sudo systemd-run --quiet --unit=fddonor --collect python3 /tmp/fd_donor.py
sleep 12
echo "--- receiver output"; sudo journalctl -u fdrecv --no-pager -o cat | tail -3
echo "--- alerts"
sudo python3 - <<'EOF2'
import json
for l in open('/var/log/xhelix/alerts.jsonl'):
    if 'workload_socket_not_in_policy' in l:
        a=json.loads(l); t=a['event']['tags']
        print(a['rule_id'], t.get('cage_workload'), 'pid',a['event'].get('pid'), t.get('fd_remote'), a['event'].get('comm'))
EOF2
sudo systemctl stop fdrecv fddonor fdl 2>/dev/null || true
