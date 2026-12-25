set -e
for i in 1 2 3 4 5 6; do
printf '# Installed for xhelix workload "app%s" (caged). Do not remove while it is caged.\n[Unit]\nAfter=xhelix.service\n\n[Service]\nSlice=xhelix-app%s.slice\nExecCondition=+/usr/local/bin/xhelixctl cage verify app%s\n' $i $i $i | sudo tee /etc/systemd/system/app$i.service.d/10-xhelix-cage.conf >/dev/null
done
sudo systemctl daemon-reload
systemctl cat app1 | grep -E "ExecCondition|After|Slice"
date +%T
echo "=== T2 (gate installed): daemon down, a restart of app1 must NOT start it"
sudo systemctl stop xhelix
sudo systemctl restart app1; echo "restart rc=$?"
systemctl show -p ActiveState -p Result -p SubState app1
systemctl is-active app1 || true
journalctl -u app1 --no-pager -n 4 -o cat | cut -c1-220
echo "-- cage still holds in the kernel with the daemon down (app6 loop):"
journalctl -u app6 --no-pager --since "-25s" -o cat | grep -E "ATTACK (tcp_other_ip|CONTROL_allowed_1.1.1.1)" | tail -2
sudo systemctl start xhelix; sleep 20
sudo systemctl restart app1; sleep 3
echo "after daemon up: app1 $(systemctl is-active app1)"
journalctl -u app1 --no-pager -n 2 -o cat | cut -c1-120
