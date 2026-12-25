set -e
sudo mkdir -p /run/relay; sudo chmod 755 /run/relay
cat > /tmp/relay_srv.py <<'EOF'
import socket,os,sys,threading
p='/run/relay/relay.sock'
if os.path.exists(p): os.unlink(p)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(p); os.chmod(p,0o666); s.listen(8)
a=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); a.bind('\0relay-abs'); a.listen(8)
d=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
dp='/run/relay/dg.sock'
if os.path.exists(dp): os.unlink(dp)
d.bind(dp); os.chmod(dp,0o666)
def acc(x):
    while True:
        c,_=x.accept(); c.close()
threading.Thread(target=acc,args=(s,),daemon=True).start()
threading.Thread(target=acc,args=(a,),daemon=True).start()
threading.Event().wait()
EOF
sudo systemd-run --quiet --unit=relay-srv --collect python3 /tmp/relay_srv.py
sleep 1
sudo ln -sf /run/relay/relay.sock /run/relay/innocent.sock
cat > /tmp/relay_cli.py <<'EOF'
import socket,sys
for kind,path in [('s','/run/relay/relay.sock'),('s','\0relay-abs'),('s','/run/relay/innocent.sock'),('d','/run/relay/dg.sock'),('s','/dev/log')]:
    try:
        t=socket.SOCK_STREAM if kind=='s' else socket.SOCK_DGRAM
        c=socket.socket(socket.AF_UNIX,t)
        if kind=='d': c.connect(path); c.send(b'x')
        else: c.connect(path)
        c.close(); print('ok',repr(path))
    except Exception as e: print('err',repr(path),e)
EOF
T0=$(date +%s)
sudo systemd-run --quiet --slice=xhelix-cagetest.slice --uid=cagetest --wait --pipe --collect python3 /tmp/relay_cli.py
sleep 3
echo "--- alerts since test start"
sudo python3 - <<EOF2
import json,time
t0=$T0
for l in open('/var/log/xhelix/alerts.jsonl'):
    try: a=json.loads(l)
    except: continue
    r=a.get('rule_id') or a.get('RuleID') or ''
    if 'unix' in r or 'cage' in r or 'workload' in r:
        ev=a.get('event') or a.get('Event') or {}
        tg=ev.get('tags') or ev.get('Tags') or {}
        print(r, tg.get('unix_path'), tg.get('unix_risk'), tg.get('cage_workload'))
EOF2
