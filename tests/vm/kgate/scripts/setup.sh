#!/bin/bash
# Run ON the disposable test VM (never the dev box). Needs /tmp/xhelix_vm (the
# xhelix_vm daemon build), /tmp/kgate (this fixture) already copied over, and a
# release deb of the same commit installed (BPF objects in /usr/lib/xhelix).
# Creates: user kgate, kgate.service in xhelix-kgate.slice, the registry entry,
# an xhelix.service drop-in (XHELIX_VM_ALLOW_ENFORCE) and swaps the daemon for
# the xhelix_vm build. cleanup.sh undoes every one of these.
set -euo pipefail
sudo systemctl stop xhelix
[ -e /usr/local/bin/xhelix.kgate-release ] || sudo cp -p /usr/local/bin/xhelix /usr/local/bin/xhelix.kgate-release
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/kgate /usr/local/bin/kgate
id kgate >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin kgate
sudo mkdir -p /var/lib/xhelix/vm-policies /etc/xhelix/workloads.d
sudo chmod 700 /var/lib/xhelix/vm-policies
sudo mkdir -p /etc/systemd/system/xhelix.service.d
printf '[Service]\nEnvironment=XHELIX_VM_ALLOW_ENFORCE=1\n' | sudo tee /etc/systemd/system/xhelix.service.d/90-kgate.conf >/dev/null
sudo tee /etc/systemd/system/kgate.service >/dev/null <<'UNIT'
[Unit]
Description=kgate caged probe
[Service]
User=kgate
RuntimeDirectory=kgate
RuntimeDirectoryMode=0755
# the hardening xhelixctl cage add demands of a caged unit
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
ExecStart=/usr/local/bin/kgate probe
Restart=always
RestartSec=1
UNIT
printf '# Installed for xhelix workload "kgate". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload kgate\nRefuseManualStop=yes\n' | sudo tee /etc/systemd/system/xhelix-kgate.slice >/dev/null
sudo mkdir -p /etc/systemd/system/kgate.service.d
printf '# Installed for xhelix workload "kgate".\n[Service]\nSlice=xhelix-kgate.slice\n' | sudo tee /etc/systemd/system/kgate.service.d/10-xhelix-cage.conf >/dev/null
sudo xhelixctl cage workload add --name kgate --kind systemd --unit kgate.service || true
sudo systemctl daemon-reload
sudo systemctl start xhelix
sleep 10
sudo systemctl start xhelix-kgate.slice
sudo systemctl start kgate.service
sleep 2
systemctl is-active xhelix kgate.service
echo "kgate cgroup: $(cat /proc/$(systemctl show -p MainPID --value kgate.service)/cgroup)"
sudo xhelixctl cage status | grep -E 'WORKLOAD|kgate'
