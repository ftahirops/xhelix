set -e
# Review bypass 3: 150 decoy unix connects exhaust the ordinary report budget;
# a LATER connect to a host-authority socket must still be reported, and the
# flood itself must raise workload_unix_connect_flood.
sudo mkdir -p /run/relay; sudo chmod 755 /run/relay
cat > /tmp/uf_srv.py <<'EOF'
import socket,os,threading
socks=[]
for i in range(150):
    a=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); a.bind('\0decoy%d'%i); a.listen(4); socks.append(a)
p='/run/relay/docker.sock'
if os.path.exists(p): os.unlink(p)
d=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); d.bind(p); os.chmod(p,0o666); d.listen(4); socks.append(d)
def acc(x):
    while True:
        c,_=x.accept(); c.close()
for x in socks: threading.Thread(target=acc,args=(x,),daemon=True).start()
threading.Event().wait()
EOF
cat > /tmp/uf_cli.py <<'EOF'
import socket
for i in range(150):
    c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect('\0decoy%d'%i); c.close()
c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect('/run/relay/docker.sock'); c.close()
print('done')
EOF
sudo systemctl stop ufsrv 2>/dev/null || true
sudo systemd-run --quiet --unit=ufsrv --collect python3 /tmp/uf_srv.py
sleep 2
sudo systemd-run --quiet --wait --pipe --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 /tmp/uf_cli.py
sleep 5
sudo python3 - <<'EOF2'
import json,collections
c=collections.Counter(); hi=[]
for l in open('/var/log/xhelix/alerts.jsonl'):
    a=json.loads(l)
    if a['rule_id'].startswith('workload_unix'):
        c[a['rule_id']]+=1
        if 'high_risk' in a['rule_id']: hi.append(a['event']['tags'].get('unix_path'))
print(dict(c)); print('high-risk paths:',hi)
EOF2
sudo systemctl stop ufsrv 2>/dev/null || true
