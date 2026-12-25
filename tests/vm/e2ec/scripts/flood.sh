PID=$(pidof xhelix | awk '{print $1}')
rss() { grep VmRSS /proc/$PID/status | awk '{print $2}'; }
echo "pid=$PID uptime_s=$(ps -o etimes= -p $PID)"
echo "T0 $(date +%T) rss_before_kb=$(rss)"
sudo xhelixctl cage run dn1 -- /usr/local/bin/denyclient flood 50000 | tail -3
echo "T1 $(date +%T) flood finished rss_kb=$(rss)"
sleep 30; echo "T2 $(date +%T) +30s rss_kb=$(rss)"
sleep 60; echo "T3 $(date +%T) +90s rss_kb=$(rss)"
sudo xhelixctl cage status | sed -n 10,16p | cut -c1-120
sudo xhelixctl telemetry health 2>&1 | grep -E "^app[0-9]|xhelix-app|xhelix-dn1|CAGE DENIALS|kernel lost" | head -12
sudo python3 /tmp/alerts_since.py 2026-12-25T08:56:30
