set -e
# Review bypass 1: a listener on port P must not exempt an outbound/donated socket
# that merely has P as its LOCAL port. Policy allows listen:tcp:8081.
sudo systemctl start xhelix 2>/dev/null; sleep 8
sudo xhelixctl cage remove cagetest >/dev/null 2>&1 || true
sudo systemctl stop xhelix || true
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/mkpolicy /usr/local/bin/mkpolicy
sudo mkdir -p /var/lib/xhelix/vm-policies; sudo chmod 700 /var/lib/xhelix/vm-policies
sudo mkpolicy /var/lib/xhelix/vm-policies cagetest 3 1.1.1.1:443/tcp listen:tcp:8081
sudo systemctl start xhelix; sleep 12
sudo xhelixctl cage add cagetest 2>&1 | head -1
cat > /tmp/wp_listener.py <<'EOF'
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('192.168.168.154',7777)); s.listen(8)
keep=[]
while True:
    c,_=s.accept(); keep.append(c)
EOF
cat > /tmp/wp_recv.py <<'EOF'
import socket,os,time,array
# the caged process opens a LISTENER on its registered port 8081 (loopback) ...
l=socket.socket(); l.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); l.bind(('0.0.0.0',8081)); l.listen(4)
p='/tmp/wpfd.sock'
if os.path.exists(p): os.unlink(p)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); os.chmod(p,0o777); s.listen(1)
c,_=s.accept()
fds=array.array('i')
msg,anc,fl,ad=c.recvmsg(16,socket.CMSG_LEN(4))
for lv,t,d in anc:
    if t==socket.SCM_RIGHTS: fds.frombytes(d[:4])
keep=socket.socket(fileno=fds[0])   # ... and holds the donated socket
print('HOLDING',flush=True)
time.sleep(25)
EOF
cat > /tmp/wp_donor.py <<'EOF'
import socket,array,time
# donor: its outbound socket uses local port 8081 from a DIFFERENT local address
t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
t.bind(('192.168.168.154',8081)); t.connect(('192.168.168.154',7777))
for i in range(50):
    try:
        u=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); u.connect('/tmp/wpfd.sock'); break
    except Exception: time.sleep(0.2)
u.sendmsg([b'x'],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[t.fileno()]))])
time.sleep(30)
EOF
sudo systemctl stop wpl wprecv wpdonor 2>/dev/null || true
sudo systemd-run --quiet --unit=wpl --collect python3 /tmp/wp_listener.py
sleep 1
sudo systemd-run --quiet --unit=wpdonor --collect python3 /tmp/wp_donor.py
sleep 1
sleep 2
sudo systemd-run --quiet --unit=wprecv --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 -u /tmp/wp_recv.py
sleep 13
echo "--- receiver"; sudo journalctl -u wprecv --no-pager -o cat | tail -2
echo "--- fd-scan alerts (expect a LOW-CONFIDENCE wildcard finding)"
sudo python3 - <<'EOF2'
import json
for l in open('/var/log/xhelix/alerts.jsonl'):
    if 'workload_socket_wildcard_port_match' in l or 'workload_socket_not_in_policy' in l:
        a=json.loads(l); t=a['event']['tags']
        print(a['event']['time'][11:19], a['rule_id'], t.get('cage_workload'), t.get('fd_local'), '->', t.get('fd_remote'))
EOF2
sudo systemctl stop wprecv wpdonor wpl 2>/dev/null || true
