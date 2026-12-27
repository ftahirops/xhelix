#!/bin/bash
# Run ON the disposable test VM. Undoes setup.sh. The xhelix daemon is
# restarted on the original release binary. Does not delete any file with rm -rf;
# files created by setup.sh are removed individually.
set -uo pipefail
sudo xhelixctl cage remove udpjudge 2>&1 | tail -2
sudo systemctl stop udpjudge.service
sudo systemctl stop xhelix
sudo rm -f /etc/xhelix/workloads.d/udpjudge.yaml /var/lib/xhelix/vm-policies/udpjudge.json
sudo rm -f /etc/systemd/system/udpjudge.service /etc/systemd/system/udpjudge.service.d/10-xhelix-cage.conf
sudo rmdir /etc/systemd/system/udpjudge.service.d
sudo rm -f /etc/systemd/system/xhelix-udpjudge.slice /etc/systemd/system/xhelix.service.d/90-udpjudge.conf
sudo rmdir /etc/systemd/system/xhelix.service.d 2>/dev/null
[ -e /usr/local/bin/xhelix.udpjudge-release ] && sudo mv /usr/local/bin/xhelix.udpjudge-release /usr/local/bin/xhelix
sudo rm -f /usr/local/bin/udpjudge /tmp/udpjudge /tmp/xhelix_vm
sudo systemctl daemon-reload
sudo systemctl start xhelix
sudo systemctl stop xhelix-udpjudge.slice 2>/dev/null
sleep 8
sudo userdel udpjudge
sudo xhelixctl cage status | grep -c udpjudge
systemctl is-active xhelix
