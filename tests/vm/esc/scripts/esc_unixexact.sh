set -e
# Round-2 review: a workload that BINDS 300 decoy sockets named like docker.sock
# and connects to them must not stop a connect to the real /run/docker.sock
# (an uncaged stand-in bound at the exact listed path) from being reported.
sudo rm -f /run/docker.sock
cat > /tmp/ux_srv.py <<'EOF'
import socket,os,threading
p='/run/docker.sock'
d=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); d.bind(p); os.chmod(p,0o666); d.listen(8)
while True:
    c,_=d.accept(); c.close()
EOF
cat > /tmp/ux_cli.py <<'EOF'
import socket,os,shutil
shutil.rmtree('/tmp/decoys',ignore_errors=True); os.makedirs('/tmp/decoys')
keep=[]
for i in range(300):
    p='/tmp/decoys/d%d-docker.sock'%i
    s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); s.listen(2); keep.append(s)
    c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect(p); c.close()
c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect('/run/docker.sock'); c.close()
print('done')
EOF
sudo systemctl stop uxsrv 2>/dev/null || true
sudo systemd-run --quiet --unit=uxsrv --collect python3 /tmp/ux_srv.py
sleep 2
sudo python3 -c "
import json
n=sum(1 for l in open('/var/log/xhelix/alerts.jsonl') if 'workload_unix_connect_high_risk' in l and '/run/docker.sock' in l)
print('real docker.sock high-risk alerts before:',n)"
sudo systemd-run --quiet --wait --pipe --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 /tmp/ux_cli.py
sleep 5
sudo python3 - <<'EOF2'
import json,collections
c=collections.Counter(); real=0
for l in open('/var/log/xhelix/alerts.jsonl'):
    a=json.loads(l)
    if a['rule_id'].startswith('workload_unix'):
        c[a['rule_id']]+=1
        if a['rule_id']=='workload_unix_connect_high_risk' and a['event']['tags'].get('unix_path')=='/run/docker.sock': real+=1
print(dict(c)); print('real /run/docker.sock high-risk alerts after:',real)
EOF2
sudo systemctl stop uxsrv 2>/dev/null || true; sudo rm -f /run/docker.sock
