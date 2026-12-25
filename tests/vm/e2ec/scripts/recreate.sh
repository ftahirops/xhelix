date +%T
echo "slice before: id=$(stat -c %i /sys/fs/cgroup/xhelix.slice/xhelix-app1.slice)"; systemctl is-active xhelix-app1.slice
sudo systemctl stop app1
sudo rmdir /sys/fs/cgroup/xhelix.slice/xhelix-app1.slice; echo "rmdir rc=$?"
ls -d /sys/fs/cgroup/xhelix.slice/xhelix-app1.slice 2>&1 | tail -1
sudo systemctl start app1; sleep 3
echo "app1: $(systemctl is-active app1)"
journalctl -u app1 --no-pager -n 3 -o cat | cut -c1-260
echo "slice after: $(stat -c %i /sys/fs/cgroup/xhelix.slice/xhelix-app1.slice 2>&1)"
sudo xhelixctl cage status | head -3
sudo xhelixctl cage verify app1; echo "verify rc=$?"
