# Runs ON VM 155 after `scripts/testvm.sh deploy 155`. Needs in /tmp: xhelix_vm (daemon, xhelix_vm tag),
# mkpolicy, denyclient, svc.py, common.py, benign.py. Safe to re-run.
set -e
sudo systemctl stop xhelix 2>/dev/null || true
grep -q 'scope: workloads' /etc/xhelix/xhelix.yaml || {
  sudo sed -i '38s/enabled: false .*/enabled: true/' /etc/xhelix/xhelix.yaml; sudo sed -i '39a\    scope: workloads' /etc/xhelix/xhelix.yaml; }
grep -q 'dedicated_cgroup_root' /etc/xhelix/xhelix.yaml || sudo sed -i '/^hardening:/a\  egressguard:\n    mode: enforce\n    dedicated_cgroup_root: /sys/fs/cgroup/xhelix.slice' /etc/xhelix/xhelix.yaml
sudo mkdir -p /etc/xhelix/workloads.d /opt/e2e
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/mkpolicy /tmp/denyclient /usr/local/bin/
sudo cp /tmp/svc.py /tmp/common.py /tmp/benign.py /opt/e2e/; sudo chmod 755 /opt/e2e; sudo chmod 644 /opt/e2e/*
# optional pprof (the daemon honours XHELIX_PPROF, localhost only)
sudo mkdir -p /etc/systemd/system/xhelix.service.d
printf '[Service]\nEnvironment=XHELIX_PPROF=127.0.0.1:6060\n' | sudo tee /etc/systemd/system/xhelix.service.d/pprof.conf >/dev/null
for u in b1 b2 b3 dn1; do id $u >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin $u; done
cat <<UNIT | sudo tee /etc/systemd/system/e2e-svc.service >/dev/null
[Unit]
Description=flood backends
[Service]
User=nobody
RuntimeDirectory=e2e-uncaged
RuntimeDirectoryPreserve=yes
ExecStart=/usr/bin/python3 /opt/e2e/svc.py
Restart=always
UNIT
mk() { # unit ports...
cat <<UNIT | sudo tee /etc/systemd/system/$1.service >/dev/null
[Unit]
Description=flood benign $1
After=network.target
[Service]
User=$1
CapabilityBoundingSet=
NoNewPrivileges=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
ExecStart=/usr/bin/python3 /opt/e2e/benign.py $2 $3
Restart=always
RestartSec=1
UNIT
}
mk b1 9101 9102; mk b2 9102 9103; mk b3 9101 9103
sudo mkdir -p /var/lib/xhelix/vm-policies; M="sudo mkpolicy /var/lib/xhelix/vm-policies"
$M b1 1 127.0.0.1:9101/tcp 127.0.0.1:9102/tcp
$M b2 1 127.0.0.1:9102/tcp 127.0.0.1:9103/tcp
$M b3 1 127.0.0.1:9101/tcp 127.0.0.1:9103/tcp
$M dn1 1 1.1.1.1:443/tcp 127.0.0.1:9301/tcp
sudo chmod 700 /var/lib/xhelix/vm-policies
sudo systemctl daemon-reload
sudo systemctl enable xhelix xhelix-health.timer
sudo systemctl enable --now e2e-svc
sudo systemctl start xhelix
sleep 12
for i in b1 b2 b3; do
  sudo xhelixctl cage workload add --name $i --kind systemd --unit $i.service >/dev/null 2>&1 || true
  printf '# Installed for xhelix workload "%s". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload %s\nRefuseManualStop=yes\n' $i $i | sudo tee /etc/systemd/system/xhelix-$i.slice >/dev/null
  sudo mkdir -p /etc/systemd/system/$i.service.d
  printf '# Installed for xhelix workload "%s".\n[Service]\nSlice=xhelix-%s.slice\n' $i $i | sudo tee /etc/systemd/system/$i.service.d/10-xhelix-cage.conf >/dev/null
done
sudo xhelixctl cage workload add --name dn1 --kind launcher --user dn1 >/dev/null 2>&1 || true
printf '[Unit]\nDescription=xhelix cage slice for workload dn1\nRefuseManualStop=yes\n' | sudo tee /etc/systemd/system/xhelix-dn1.slice >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart xhelix   # the daemon reads the workload registry once, at start
sleep 12
for i in b1 b2 b3; do sudo xhelixctl cage add $i 2>&1 | head -2; done
sudo systemctl daemon-reload; sudo systemctl start xhelix-dn1.slice
sudo systemctl stop b1 b2 b3 2>/dev/null || true
for i in b1 b2 b3; do sudo xhelixctl cage add $i 2>&1 | head -2; done
sudo xhelixctl cage add dn1 2>&1 | head -2
for i in b1 b2 b3; do sudo systemctl start xhelix-$i.slice; sudo systemctl enable --now $i.service; done
sleep 8
sudo xhelixctl cage status | head -20
sudo xhelixctl health | tail -8
