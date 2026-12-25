# Runs ON the VM: set hardening.mem_hardening.memory_limit_mb (arg 1, MB) in the daemon config and restart.
set -e
MB=${1:-1300}
if ! sudo grep -q mem_hardening /etc/xhelix/xhelix.yaml; then
  sudo sed -i "/^hardening:/a\  mem_hardening:\n    memory_limit_mb: $MB" /etc/xhelix/xhelix.yaml
fi
sudo systemctl restart xhelix
sleep 100
sudo journalctl -u xhelix --no-pager --since "-2min" | grep -i memhardening | cut -c1-200 || true
