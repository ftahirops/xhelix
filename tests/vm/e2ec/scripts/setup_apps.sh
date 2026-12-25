set -e
sudo cp /tmp/app3.py /tmp/app5.py /opt/e2e/; sudo cp /tmp/relay5433.py /opt/dettest/relay5433.py; sudo chmod 644 /opt/e2e/* /opt/dettest/*
for i in 1 2 3 4 5 6; do id app$i >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin app$i; done
mk_unit() { # name user exec [extra]
  sudo tee /etc/systemd/system/$1.service >/dev/null <<UNIT
[Unit]
Description=e2e $1
After=network.target
[Service]
User=$2
Environment=PYTHONUNBUFFERED=1
$4
ExecStart=/usr/bin/python3 $3
Restart=always
RestartSec=2
UNIT
}
mk_unit e2e-svc nobody /opt/e2e/svc.py "RuntimeDirectory=e2e-uncaged
RuntimeDirectoryPreserve=yes"
mk_unit e2e-db nobody /opt/dettest/dbserver.py ""
mk_unit e2e-relay nobody /opt/dettest/relay5433.py ""
for i in 1 2 3 4 5 6; do
  extra=""
  [ $i = 6 ] && extra="Environment=QUIET_SECS=100000"
  mk_unit app$i app$i /opt/e2e/app$i.py "$extra"
  sudo xhelixctl cage workload add --name app$i --kind systemd --unit app$i.service >/dev/null
  printf '# Installed for xhelix workload "app%s". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload app%s\nRefuseManualStop=yes\n' $i $i | sudo tee /etc/systemd/system/xhelix-app$i.slice >/dev/null
  sudo mkdir -p /etc/systemd/system/app$i.service.d
  printf '# Installed for xhelix workload "app%s".\n[Service]\nSlice=xhelix-app%s.slice\n' $i $i | sudo tee /etc/systemd/system/app$i.service.d/10-xhelix-cage.conf >/dev/null
done
sudo systemctl daemon-reload
sudo systemctl restart xhelix
sleep 10
sudo systemctl enable --now e2e-svc e2e-db e2e-relay
for i in 1 2 3 4 5 6; do sudo systemctl start xhelix-app$i.slice; sudo systemctl enable --now app$i.service; done
sleep 5
systemctl is-active e2e-svc e2e-db e2e-relay app1 app2 app3 app4 app5 app6
for i in 1 2 3 4 5 6; do echo "app$i cgroup: $(cat /proc/$(systemctl show -p MainPID --value app$i)/cgroup)"; done
sudo xhelixctl health | tail -12
