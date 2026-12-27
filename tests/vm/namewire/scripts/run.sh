#!/bin/bash
# Namewire proof, run ON a disposable VM (never the dev box). Usage: run.sh PHASE
#   setup     install the xhelix_vm test build (backups kept in /tmp/nw-backup), unit, stand-in policy
#   start     start the daemon, arm the cage, start the app, let virtual hours pass
#   rotate    rotate the test name to a new address and show what the cage does
#   check     judge the history the daemon wrote with the real shadow evaluator
#   restart   restart the daemon, show the history survived
#   disabled  cage.dns_refresh=false: nothing is recorded, status says so
#   cleanup   undo everything setup/start changed
# Needs /tmp/{xhelix_vm,xhelixctl,mkpolicy,namecheck,nwapp.py} copied over first.
set -e
HOST=api.namewire.test
HIST=/var/lib/xhelix/shadow-names.json
SCALE=${SCALE:-360}
logs() { sudo journalctl -u nwapp --no-pager -n "${1:-2}" -o cat | cut -c1-160; }
case "$1" in
setup)
  sudo mkdir -p /tmp/nw-backup
  [ -f /tmp/nw-backup/xhelix ] || sudo cp /usr/local/bin/xhelix /usr/local/bin/xhelixctl /tmp/nw-backup/
  [ -f /tmp/nw-backup/xhelix.yaml ] || sudo cp /etc/xhelix/xhelix.yaml /tmp/nw-backup/
  sudo systemctl stop xhelix
  sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
  sudo install -m0755 /tmp/xhelixctl /usr/local/bin/xhelixctl
  sudo install -m0755 /tmp/mkpolicy /tmp/namecheck /usr/local/bin/
  sudo mkdir -p /opt/nw /etc/systemd/system/xhelix.service.d
  sudo cp /tmp/nwapp.py /opt/nw/; sudo chmod 755 /opt/nw; sudo chmod 644 /opt/nw/nwapp.py
  id nwapp >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin nwapp
  printf '[Service]\nEnvironment=XHELIX_VM_CLOCK_SCALE=%s\nEnvironment=XHELIX_VM_ALLOW_ENFORCE=1\n' "$SCALE" | sudo tee /etc/systemd/system/xhelix.service.d/20-namewire.conf >/dev/null
  sudo tee /etc/systemd/system/nwapp.service >/dev/null <<'UNIT'
[Unit]
Description=namewire proof app
After=network.target
[Service]
User=nwapp
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/nw/nwapp.py
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=yes
UNIT
  sudo xhelixctl cage workload add --name nwapp --kind systemd --unit nwapp.service >/dev/null || true
  printf '# Installed for xhelix workload "nwapp". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload nwapp\nRefuseManualStop=yes\n' | sudo tee /etc/systemd/system/xhelix-nwapp.slice >/dev/null
  sudo mkdir -p /etc/systemd/system/nwapp.service.d
  printf '# Installed for xhelix workload "nwapp".\n[Service]\nSlice=xhelix-nwapp.slice\n' | sudo tee /etc/systemd/system/nwapp.service.d/10-xhelix-cage.conf >/dev/null
  sudo systemctl daemon-reload
  # the name resolves (system resolver, /etc/hosts) to documentation address .50
  sudo sed -i "/$HOST/d" /etc/hosts
  echo "203.0.113.50 $HOST" | sudo tee -a /etc/hosts >/dev/null
  # stand-in (hand-sealed) policy: ONLY the name; the xhelix_vm build reads it
  sudo mkdir -p /var/lib/xhelix/vm-policies
  sudo mkpolicy /var/lib/xhelix/vm-policies nwapp 1 name:$HOST:18443/tcp
  sudo chmod 700 /var/lib/xhelix/vm-policies
  sudo rm -f $HIST /var/lib/xhelix/vm-clock.json /var/lib/xhelix/vm-clock.freeze
  sudo sed -i 's/^  dns_refresh: .*/  dns_refresh: true/' /etc/xhelix/xhelix.yaml
  grep -n -B1 dns_refresh /etc/xhelix/xhelix.yaml
  echo SETUP_DONE
  ;;
start)
  sudo systemctl start xhelix
  sleep 12
  sudo systemctl stop nwapp 2>/dev/null || true
  sudo systemctl start xhelix-nwapp.slice
  sudo xhelixctl cage add nwapp 2>&1 | head -4
  sudo systemctl start nwapp
  sudo journalctl -u xhelix --no-pager | grep -E "xhelix-vm|cage dns refresh" | tail -3 | cut -c1-200
  sleep "${WAIT:-110}"
  echo "--- app (answer A=.50 allowed by the name, .51 not)"; logs 2
  echo "--- cage dns status"; sudo xhelixctl cage dns status 2>&1 | head -14
  echo "--- history file"; sudo python3 -c "import json;d=json.load(open('$HIST'));[print(n['host'],n['port'],[(s['at'],s['addrs']) for s in n['snaps']]) for n in d['names']]"
  ;;
rotate)
  sudo sed -i "s/^203.0.113.50 $HOST/203.0.113.51 $HOST/" /etc/hosts
  grep "$HOST" /etc/hosts
  sleep "${WAIT:-25}"
  echo "--- app after the rotation (old .50 must now be EPERM, new .51 open)"; logs 2
  sudo xhelixctl cage dns status 2>&1 | grep -E "$HOST|203.0" | head -4
  ;;
check)
  sudo namecheck $HIST $HOST 18443 203.0.113.50 203.0.113.51 "${MINH:-8}"
  ;;
restart)
  sudo ls -la --time-style=full-iso $HIST | cut -c1-120
  sudo systemctl restart xhelix
  sleep 15
  sudo systemctl is-active xhelix
  sudo journalctl -u xhelix --no-pager --since "-30s" | grep -iE "name history|shadow name" | head -3
  sudo namecheck $HIST $HOST 18443 203.0.113.50 203.0.113.51 "${MINH:-8}"
  ;;
disabled)
  sudo systemctl stop nwapp || true
  sudo systemctl stop xhelix
  sudo mv $HIST $HIST.enabled-run
  sudo sed -i 's/^  dns_refresh: .*/  dns_refresh: false/' /etc/xhelix/xhelix.yaml
  sudo systemctl start xhelix
  sleep 20
  sudo xhelixctl cage dns status 2>&1 | head -3
  if sudo test -e $HIST; then echo "FAIL: history file written with the wiring off"; else echo "PASS: no history file with cage.dns_refresh=false"; fi
  ;;
cleanup)
  sudo systemctl stop nwapp 2>/dev/null || true
  sudo systemctl stop xhelix
  sudo xhelixctl cage remove nwapp 2>&1 | head -2 || true
  sudo xhelixctl cage workload remove nwapp 2>&1 | head -2 || true
  sudo systemctl stop xhelix-nwapp.slice 2>/dev/null || true
  sudo rm -f /etc/systemd/system/nwapp.service /etc/systemd/system/xhelix-nwapp.slice /etc/systemd/system/xhelix.service.d/20-namewire.conf
  sudo rm -f /etc/systemd/system/nwapp.service.d/10-xhelix-cage.conf
  sudo rmdir /etc/systemd/system/nwapp.service.d 2>/dev/null || true
  sudo rm -f /var/lib/xhelix/vm-policies/nwapp.json $HIST $HIST.enabled-run /var/lib/xhelix/vm-clock.json /var/lib/xhelix/vm-clock.freeze
  sudo sed -i "/$HOST/d" /etc/hosts
  sudo rm -f /opt/nw/nwapp.py; sudo rmdir /opt/nw 2>/dev/null || true
  sudo install -m0755 /tmp/nw-backup/xhelix /tmp/nw-backup/xhelixctl /usr/local/bin/
  sudo cp /tmp/nw-backup/xhelix.yaml /etc/xhelix/xhelix.yaml
  sudo systemctl daemon-reload
  sudo systemctl start xhelix
  sleep 8
  systemctl is-active xhelix
  sudo xhelixctl health | tail -3
  ;;
*) echo "usage: run.sh setup|start|rotate|check|restart|disabled|cleanup"; exit 2 ;;
esac
