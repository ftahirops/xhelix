set -e
sudo systemctl stop xhelix || true
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/mkpolicy /usr/local/bin/mkpolicy
if ! sudo grep -q '^  egressguard:' /etc/xhelix/xhelix.yaml; then
  sudo sed -i '/^hardening:/a\  egressguard:\n    mode: enforce\n    dedicated_cgroup_root: /sys/fs/cgroup/xhelix.slice' /etc/xhelix/xhelix.yaml
fi
sudo grep -n -A4 '^hardening' /etc/xhelix/xhelix.yaml | head -8
sudo mkdir -p /var/lib/xhelix/vm-policies
sudo mkpolicy /var/lib/xhelix/vm-policies cagetest 1 1.1.1.1:443/tcp
sudo chmod 700 /var/lib/xhelix/vm-policies
sudo systemctl start xhelix
sleep 12
sudo xhelixctl cage add cagetest 2>&1 | head -5
sudo xhelixctl cage status 2>&1 | head -6
