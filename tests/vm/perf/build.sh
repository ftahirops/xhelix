# On the dev box (not the VMs): build everything the perf harness ships. CGO off, as always.
set -e
O=${1:-/tmp/perfbuild}; mkdir -p $O; export CGO_ENABLED=0
go build -tags xhelix_vm -o $O/xhelix_vm ./cmd/xhelix     # TEST daemon: refuses to arm unless XHELIX_VM_ALLOW_ENFORCE=1, reads hand-sealed policies
go build -o $O/xhelix_rel ./cmd/xhelix                      # RELEASE daemon (cannot arm a cage without a real signed activation)
go build -o $O/xhelixctl ./cmd/xhelixctl
go build -tags xhelix_vm -o $O/mkpolicy ./tests/vm/e2ea     # hand-seals policies
go build -o $O/perfapp ./tests/vm/perf/app
# copy $O/{xhelix_vm,xhelix_rel,xhelixctl,mkpolicy,perfapp} + tests/vm/perf/{perf.py,setup.sh,run_*.sh} to /tmp on the VM
# (the VM's /usr/lib/xhelix/*.o must be the matching BPF objects: deploy the deb first), then on the VM:
#   bash /tmp/setup.sh 1          # 100 / 256 for S4
#   nohup bash /tmp/run_all.sh  /var/tmp/perf-results &     # S1-S3 x3: baseline, observe, enforce, observe_rel (rotated order)
#   nohup bash /tmp/run_more.sh /var/tmp/perf-results &     # unscoped S1-S3 x3 + warm idle x3
#   python3 /opt/perf/perf.py s5 enforce DIR; python3 /opt/perf/perf.py s5 observe DIR
#   bash /tmp/run_s4.sh DIR; PERF_S4_ACTIVE=20 python3 /opt/perf/perf.py s4 enforce 256 DIR/n256
# then on the dev box: python3 tests/vm/perf/analyze.py RESULTS_DIR
