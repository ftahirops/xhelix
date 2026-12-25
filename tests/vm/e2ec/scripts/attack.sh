date +%T
sudo mkdir -p /etc/systemd/system/app6.service.d
printf '[Service]\nEnvironment=QUIET_SECS=0\n' | sudo tee /etc/systemd/system/app6.service.d/30-attack.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart app6
sleep 45
sudo journalctl -u app6 --no-pager -n 60 -o cat | grep -E "ATTACK" | cut -c1-170 | head -40
