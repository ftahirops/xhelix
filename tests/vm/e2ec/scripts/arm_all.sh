set -e
sudo systemctl stop xhelix
sudo install -m0755 /tmp/xhelix_vm /usr/local/bin/xhelix
sudo mkdir -p /var/lib/xhelix/vm-policies
M="sudo mkpolicy /var/lib/xhelix/vm-policies"
$M app1 1 1.1.1.1:443/tcp 127.0.0.1:9101/tcp
$M app2 1 1.1.1.1:443/tcp listen:tcp:9201
$M app3 1 127.0.0.1:8080/tcp 127.0.0.1:5432/tcp 127.0.0.53:53/udp 127.0.0.53:53/tcp 1.1.1.1:53/udp listen:tcp:8080
$M app4 1 127.0.0.53:53/udp 127.0.0.53:53/tcp name:one.one.one.one:443/tcp name:example.com:443/tcp
$M app5 1 127.0.0.1:5433/tcp 1.1.1.1:53/udp
$M app6 1 1.1.1.1:443/tcp 127.0.0.1:9101/tcp
sudo chmod 700 /var/lib/xhelix/vm-policies
# leftover UNSIGNED per-workload dns files: must have no effect
echo '{"names":[{"host":"example.org","port":443,"proto":"tcp"}]}' | sudo tee /etc/xhelix/workloads.d/app4.dns.json >/dev/null
echo '{"names":[{"host":"example.net","port":443,"proto":"tcp"}]}' | sudo tee /etc/xhelix/workloads.d/app1.dns.json >/dev/null
sudo systemctl start xhelix
sleep 10
for i in 1 2 3 4 5 6; do sudo systemctl stop app$i.service; done
for i in 1 2 3 4 5 6; do echo "--- cage add app$i"; sudo xhelixctl cage add app$i 2>&1 | head -4; done
for i in 1 2 3 4 5 6; do sudo systemctl start app$i.service; done
sleep 15
sudo xhelixctl cage status
sudo xhelixctl health | tail -12
