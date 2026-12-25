set -e
sudo sed -n 37,40p /etc/xhelix/xhelix.yaml
sudo sed -i '38s/enabled: false .*/enabled: true/' /etc/xhelix/xhelix.yaml; sudo sed -i '39a\    scope: workloads' /etc/xhelix/xhelix.yaml
sudo sed -n 36,42p /etc/xhelix/xhelix.yaml
sudo sed -i '/^hardening:/a\  egressguard:\n    mode: enforce\n    dedicated_cgroup_root: /sys/fs/cgroup/xhelix.slice' /etc/xhelix/xhelix.yaml
sudo grep -n -A5 '^hardening' /etc/xhelix/xhelix.yaml
sudo mkdir -p /etc/xhelix/workloads.d
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/mkpolicy /tmp/denyclient /usr/local/bin/
sudo mkdir -p /opt/e2e /opt/dettest
sudo cp /tmp/app?.py /tmp/svc.py /tmp/common.py /opt/e2e/
sudo cp /tmp/dnsq.py /tmp/benign.py /tmp/tunnel.py /tmp/relay.py /tmp/dbserver.py /tmp/q.py /opt/dettest/
sudo chmod 755 /opt/e2e /opt/dettest; sudo chmod 644 /opt/e2e/* /opt/dettest/*
sudo systemctl enable xhelix xhelix-health.timer
