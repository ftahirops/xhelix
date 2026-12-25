sudo systemctl add-wants multi-user.target app1.service app2.service app3.service app4.service app5.service app6.service app7.service e2e-svc.service e2e-db.service e2e-relay.service
ls /etc/systemd/system/multi-user.target.wants/ | tr '\n' ' '
echo
sudo xhelixctl cage workload list | tail -2
date +%T
