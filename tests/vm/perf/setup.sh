# Runs ON a perf VM (154 or 155) as the ubuntu user, after copying to /tmp:
#   xhelix_vm xhelix_rel xhelixctl mkpolicy perfapp perf.py   (built by build.sh on the dev box)
# usage: setup.sh N     # register N launcher workloads perf1..perfN (N=1 for S1-S3; more for S4)
# Idempotent. Moves other agents' leftover workload registry / receipts aside (mv, nothing deleted).
set -e
N=${1:-1}
sudo systemctl stop xhelix 2>/dev/null || true
sudo systemctl stop e2e-svc b1 b2 b3 2>/dev/null || true
sudo systemctl disable e2e-svc b1 b2 b3 2>/dev/null || true
# leftover workloads of earlier test runs would be re-armed/observed by the daemon: set them aside
if ls /etc/xhelix/workloads.d/*.yaml >/dev/null 2>&1; then
  sudo mkdir -p /etc/xhelix/workloads.d.pre-perf
  for f in /etc/xhelix/workloads.d/*.yaml; do case $(basename $f) in perf*) ;; *) sudo mv $f /etc/xhelix/workloads.d.pre-perf/ ;; esac; done
fi
if [ -d /var/lib/xhelix/cage ] && [ ! -e /var/lib/xhelix/cage.pre-perf ]; then sudo mv /var/lib/xhelix/cage /var/lib/xhelix/cage.pre-perf; fi
grep -q 'scope: workloads' /etc/xhelix/xhelix.yaml || {
  sudo sed -i '38s/enabled: false .*/enabled: true/' /etc/xhelix/xhelix.yaml; sudo sed -i '39a\    scope: workloads' /etc/xhelix/xhelix.yaml; }
grep -q 'dedicated_cgroup_root' /etc/xhelix/xhelix.yaml || sudo sed -i '/^hardening:/a\  egressguard:\n    mode: enforce\n    dedicated_cgroup_root: /sys/fs/cgroup/xhelix.slice' /etc/xhelix/xhelix.yaml
sudo mkdir -p /etc/xhelix/workloads.d /opt/perf /var/lib/xhelix/vm-policies
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo install -m0755 /tmp/xhelix_rel /usr/local/bin/xhelix.release
sudo install -m0755 /tmp/xhelixctl /usr/local/bin/xhelixctl
sudo install -m0755 /tmp/mkpolicy /usr/local/bin/mkpolicy
sudo install -m0755 /tmp/perfapp /opt/perf/perfapp
sudo install -m0755 /tmp/perf.py /opt/perf/perf.py
sudo chmod 755 /opt/perf
# the test daemon refuses to arm without this (a test binary must never enforce by accident); no pprof, no clock scale
sudo rm -f /etc/systemd/system/xhelix.service.d/pprof.conf
sudo mkdir -p /etc/systemd/system/xhelix.service.d
printf '[Service]\nEnvironment=XHELIX_VM_ALLOW_ENFORCE=1\n' | sudo tee /etc/systemd/system/xhelix.service.d/30-perf.conf >/dev/null
id perfu >/dev/null 2>&1 || sudo useradd -r -M -s /usr/sbin/nologin perfu
cat <<UNIT | sudo tee /etc/systemd/system/perf-svc.service >/dev/null
[Unit]
Description=perf backends (uncaged)
[Service]
User=nobody
LimitNOFILE=65536
ExecStart=/opt/perf/perfapp server 127.0.0.1:9401,127.0.0.1:9402,127.0.0.2:9401
Restart=always
UNIT
for i in $(seq 1 $N); do
  w=perf$i
  [ -f /etc/xhelix/workloads.d/$w.yaml ] || sudo xhelixctl cage workload add --name $w --kind launcher --user perfu >/dev/null
  printf '# Installed for xhelix workload "%s". Do not stop or remove while the workload is caged.\n[Unit]\nDescription=xhelix cage slice for workload %s\nRefuseManualStop=yes\n' $w $w | sudo tee /etc/systemd/system/xhelix-$w.slice >/dev/null
  sudo mkpolicy /var/lib/xhelix/vm-policies $w 1 127.0.0.1:9401/tcp
done
sudo chmod 700 /var/lib/xhelix/vm-policies
sudo systemctl daemon-reload
sudo systemctl enable --now perf-svc
echo "workloads: $(ls /etc/xhelix/workloads.d | wc -l)"
