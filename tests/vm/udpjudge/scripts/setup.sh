#!/bin/bash
# Run ON the disposable test VM (never the dev box). Needs /tmp/xhelix_vm (the
# xhelix_vm daemon build), /tmp/udpjudge (this fixture) already copied over, and a
# release deb of the same commit installed (BPF objects in /usr/lib/xhelix).
# Creates: user udpjudge, udpjudge.service in xhelix-udpjudge.slice, the registry entry,
# an xhelix.service drop-in (XHELIX_VM_ALLOW_ENFORCE) and swaps the daemon for
# the xhelix_vm build. cleanup.sh undoes every one of these.
set -euo pipefail
sudo systemctl stop xhelix
[ -e /usr/local/bin/xhelix.udpjudge-release ] || sudo cp -p /usr/local/bin/xhelix /usr/local/bin/xhelix.udpjudge-release
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/udpjudge /usr/local/bin/udpjudge
id udpjudge >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin udpjudge
sudo mkdir -p /var/lib/xhelix/vm-policies /etc/xhelix/workloads.d
sudo chmod 700 /var/lib/xhelix/vm-policies
sudo mkdir -p /etc/systemd/system/xhelix.service.d
printf '[Service]\nEnvironment=XHELIX_VM_ALLOW_ENFORCE=1\n' | sudo tee /etc/systemd/system/xhelix.service.d/90-udpjudge.conf >/dev/null
sudo tee /etc/systemd/system/udpjudge.service >/dev/null <<'UNIT'
[Unit]
Description=udpjudge caged probe
[Service]
User=udpjudge
RuntimeDirectory=udpjudge
RuntimeDirectoryMode=0755
# the hardening xhelixctl cage add demands of a caged unit
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
ExecStart=/usr/local/bin/udpjudge probe
Restart=always
RestartSec=1
UNIT
printf '# Installed for xhelix workload "udpjudge". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload udpjudge\nRefuseManualStop=yes\n' | sudo tee /etc/systemd/system/xhelix-udpjudge.slice >/dev/null
sudo mkdir -p /etc/systemd/system/udpjudge.service.d
printf '# Installed for xhelix workload "udpjudge".\n[Service]\nSlice=xhelix-udpjudge.slice\n' | sudo tee /etc/systemd/system/udpjudge.service.d/10-xhelix-cage.conf >/dev/null
sudo xhelixctl cage workload add --name udpjudge --kind systemd --unit udpjudge.service || true
sudo systemctl daemon-reload
sudo systemctl start xhelix
sleep 10
sudo systemctl start xhelix-udpjudge.slice
sudo systemctl start udpjudge.service
sleep 2
systemctl is-active xhelix udpjudge.service
echo "udpjudge cgroup: $(cat /proc/$(systemctl show -p MainPID --value udpjudge.service)/cgroup)"
sudo xhelixctl cage status | grep -E 'WORKLOAD|udpjudge'
