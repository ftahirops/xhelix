set -e
id app7 >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin app7
sudo cp /tmp/app7.py /opt/e2e/app7.py; sudo chmod 644 /opt/e2e/app7.py
sudo tee /etc/systemd/system/app7.service >/dev/null <<UNIT
[Unit]
Description=e2e app7
After=network.target
[Service]
User=app7
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/e2e/app7.py
Restart=always
RestartSec=2
UNIT
sudo xhelixctl cage workload add --name app7 --kind systemd --unit app7.service >/dev/null
printf '# Installed for xhelix workload "app7". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload app7\nRefuseManualStop=yes\n' | sudo tee /etc/systemd/system/xhelix-app7.slice >/dev/null
sudo mkdir -p /etc/systemd/system/app7.service.d
printf '# Installed for xhelix workload "app7".\n[Service]\nSlice=xhelix-app7.slice\n' | sudo tee /etc/systemd/system/app7.service.d/10-xhelix-cage.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable xhelix-app7.slice 2>&1 | tail -1 || true
sudo systemctl enable app7.service 2>&1 | tail -1
sudo xhelixctl cage workload list
sudo systemctl is-enabled app1 app2 app3 app4 app5 app6 app7 xhelix e2e-svc e2e-db e2e-relay
