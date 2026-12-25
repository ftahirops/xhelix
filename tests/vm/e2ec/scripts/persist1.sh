date +%T
ls /etc/systemd/system/app1.service.d/; cat /etc/systemd/system/app1.service.d/*gate* 2>/dev/null | head -8; systemctl cat xhelix | grep -E "Restart|ExecStop|ExecStart"
echo "=== T1 kill -9 the daemon"
PID=$(pidof xhelix | awk '{print $1}'); sudo kill -9 $PID; sleep 25
echo "daemon: $(systemctl is-active xhelix) newpid=$(pidof xhelix)"
sudo xhelixctl cage status | head -8
journalctl -u app6 --no-pager --since "-30s" -o cat | grep -E "ATTACK (tcp_other_ip|CONTROL_allowed_1.1.1.1)" | tail -2
echo "=== T2 daemon down: gate must refuse"
sudo systemctl stop xhelix
sudo xhelixctl cage verify app1; echo "cage verify app1 exit=$?"
sudo systemctl restart app1; echo "restart app1 rc=$?"; systemctl is-active app1
journalctl -u app1 --no-pager -n 4 -o cat | cut -c1-200
echo "-- while the daemon is down the kernel cage still holds (app6 attack loop)"
journalctl -u app6 --no-pager --since "-25s" -o cat | grep -E "ATTACK (tcp_other_ip|CONTROL_allowed_1.1.1.1)" | tail -2
sudo systemctl start xhelix; sleep 20
sudo xhelixctl cage verify app1; echo "cage verify app1 exit=$? (daemon up)"
sudo systemctl restart app1; sleep 3; systemctl is-active app1
