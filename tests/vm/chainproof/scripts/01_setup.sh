set -e
# Chain proof setup on a disposable VM: two non-root workloads (egress app,
# inbound server), an operator key, the xhelix_vm daemon with the accelerated
# clock and the REAL policy source. TEST ONLY.
SCALE=${SCALE:-360}
sudo systemctl stop xhelix
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/xhelixctl /usr/local/bin/xhelixctl
sudo mkdir -p /opt/chain /etc/xhelix/workloads.d /etc/xhelix/behavior/trusted-keys.d
sudo cp /tmp/chain_egress.py /tmp/chain_server.py /opt/chain/; sudo chmod 755 /opt/chain; sudo chmod 644 /opt/chain/*
for u in chaina chainb; do id $u >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin $u; done
mk_unit() { # name user script
  sudo tee /etc/systemd/system/$1.service >/dev/null <<UNIT
[Unit]
Description=chain proof $1
After=network.target
[Service]
User=$2
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 $3
Restart=always
RestartSec=2
UNIT
}
mk_unit chain-a chaina /opt/chain/chain_egress.py
mk_unit chain-b chainb /opt/chain/chain_server.py
for w in "chaina chain-a" "chainb chain-b"; do
  set -- $w
  sudo xhelixctl cage workload add --name $1 --kind systemd --unit $2.service >/dev/null
  printf '# Installed for xhelix workload "%s". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload %s\nRefuseManualStop=yes\n' $1 $1 | sudo tee /etc/systemd/system/xhelix-$1.slice >/dev/null
  sudo mkdir -p /etc/systemd/system/$2.service.d
  printf '# Installed for xhelix workload "%s".\n[Unit]\nAfter=xhelix.service\n\n[Service]\nSlice=xhelix-%s.slice\nExecCondition=+/usr/local/bin/xhelixctl cage verify %s\n' $1 $1 $1 | sudo tee /etc/systemd/system/$2.service.d/10-xhelix-cage.conf >/dev/null
done
# operator key (private key stays root-only on the VM; the daemon trusts the .pub)
if [ ! -f /etc/xhelix/brp/vmop.key ]; then sudo xhelixctl brp keygen --signer vmop --out-dir /etc/xhelix/brp >/dev/null; fi
sudo cp /etc/xhelix/brp/trusted-keys.d/vmop.pub /etc/xhelix/behavior/trusted-keys.d/vmop.pub
# the test daemon: accelerated clock + the REAL policy store. Never a release build.
sudo mkdir -p /etc/systemd/system/xhelix.service.d
printf '[Service]\nEnvironment=XHELIX_VM_CLOCK_SCALE=%s\nEnvironment=XHELIX_VM_REAL_POLICY=1\nEnvironment=XHELIX_VM_ALLOW_ENFORCE=1\n' "$SCALE" | sudo tee /etc/systemd/system/xhelix.service.d/20-vmchain.conf >/dev/null
sudo systemctl daemon-reload
sudo rm -f /var/lib/xhelix/vm-clock.freeze
sudo systemctl start xhelix
sleep 12
sudo systemctl start xhelix-chaina.slice xhelix-chainb.slice
sudo systemctl start chain-a chain-b
sleep 5
systemctl is-active xhelix chain-a chain-b
sudo journalctl -u xhelix --no-pager | grep -E "xhelix-vm" | tail -3 | cut -c1-240
sudo xhelixctl health | tail -6
