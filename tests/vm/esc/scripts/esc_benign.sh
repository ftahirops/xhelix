set -e
sudo xhelixctl cage workload remove cagetest >/dev/null
sudo xhelixctl cage workload add --name cagetest --kind launcher --user cagetest --unix-allow /tmp/own.sock >/dev/null
sudo systemctl restart xhelix; sleep 12
sudo xhelixctl cage status 2>&1 | head -3
cat > /tmp/benign.py <<'EOF'
import socket,os,pwd,subprocess,threading,time,sys
p='/tmp/own.sock'
if os.path.exists(p): os.unlink(p)
srv=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); srv.bind(p); srv.listen(8)
def acc():
    while True:
        c,_=srv.accept(); c.recv(10); c.close()
threading.Thread(target=acc,daemon=True).start()
end=time.time()+float(sys.argv[1])
n=0
while time.time()<end:
    n+=1
    try:
        d=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); d.connect('/dev/log'); d.send(b'<14>benign test'); d.close()
    except Exception: pass
    pwd.getpwuid(os.getuid())
    c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); c.connect(p); c.send(b'x'); c.close()
    if n%5==0:
        try:
            t=socket.create_connection(('1.1.1.1',443),timeout=1); t.close()
        except Exception: pass
    if n%3==0: subprocess.run(['/bin/true'])
    open('/tmp/benign.out','a').write('x\n')
    time.sleep(1)
EOF
sudo python3 - <<'EOF2' > /tmp/benign_before.txt
n=0
for l in open('/var/log/xhelix/alerts.jsonl'): n+=1
print(n)
EOF2
cat /tmp/benign_before.txt
sudo systemctl stop benign 2>/dev/null || true
sudo systemd-run --quiet --unit=benign --slice=xhelix-cagetest.slice --uid=cagetest --collect python3 /tmp/benign.py 1320
date +%T
