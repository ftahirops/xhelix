set -e
# Round-3 review: workload A flooding a rule's quota must not silence workload B.
# A = cagetest (40 distinct unlisted unix names), B = quiet (one unlisted socket).
cat > /tmp/rl_srv.py <<'EOF'
import socket,os,threading
socks=[]
for i in range(40):
    a=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); a.bind('\0rlflood%d'%i); a.listen(4); socks.append(a)
p='/run/relay/b-target.sock'
os.makedirs('/run/relay',exist_ok=True)
if os.path.exists(p): os.unlink(p)
b=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); b.bind(p); os.chmod(p,0o666); b.listen(4); socks.append(b)
def acc(x):
    while True:
        c,_=x.accept(); c.close()
for x in socks: threading.Thread(target=acc,args=(x,),daemon=True).start()
threading.Event().wait()
EOF
cat > /tmp/rl_a.py <<'EOF'
import socket
for i in range(40):
    c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect('\0rlflood%d'%i); c.close()
EOF
cat > /tmp/rl_b.py <<'EOF'
import socket
c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect('/run/relay/b-target.sock'); c.close()
EOF
sudo systemctl stop rlsrv 2>/dev/null || true
sudo systemd-run --quiet --unit=rlsrv --collect python3 /tmp/rl_srv.py
sleep 2
sudo systemd-run --quiet --wait --pipe --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 /tmp/rl_a.py
sleep 1
sudo systemd-run --quiet --wait --pipe --slice=xhelix-quiet.slice --uid=quietu --collect python3 /tmp/rl_b.py
sleep 12
sudo python3 - <<'EOF2'
import json,collections
c=collections.Counter()
for l in open('/var/log/xhelix/alerts.jsonl'):
    a=json.loads(l)
    if a['rule_id']=='workload_unix_connect_unlisted':
        t=a['event']['tags']; c[t.get('cage_workload')]+=1
        if t.get('unix_path')=='/run/relay/b-target.sock': print('B alert:',a['event']['time'][11:19],t.get('cage_workload'),t.get('unix_path'))
print('unlisted alerts by workload (cumulative):',dict(c))
EOF2
sudo systemctl stop rlsrv 2>/dev/null || true
