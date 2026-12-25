sudo xhelixctl cage remove app1 2>&1 | head -2
sudo xhelixctl cage add app1 2>&1 | head -2
sudo systemctl start app1; sleep 4
echo "app1: $(systemctl is-active app1)"
sudo xhelixctl cage status | head -3
sudo systemd-run --quiet --wait --pipe --collect --slice=xhelix-app1.slice -p User=app1 /usr/bin/python3 -c '
import socket
for a in (("1.0.0.1",443),("1.1.1.1",443)):
    s=socket.socket(); s.settimeout(3)
    try: s.connect(a); print(a,"ALLOWED")
    except Exception as e: print(a,"DENIED",type(e).__name__)'
sudo xhelixctl health | grep -v "^OK" | cut -c1-200
