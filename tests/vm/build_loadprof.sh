#!/bin/sh
# Build the guest-only overload profiler fixture and stage the daemon, ctl, the
# packaged config and the fresh sensor ELF. Never loads/attaches BPF on the host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
bash tests/vm/build_egressguard.sh
test -f dist/bpf/xhelix-progs.o || { echo 'run make ebpf first'; exit 2; }
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-loadprof" ./tests/vm/loadprof
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$output/xhelix" ./cmd/xhelix
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$output/xhelixctl" ./cmd/xhelixctl
install -m 0444 dist/bpf/xhelix-progs.o "$output/xhelix-progs.o"
# Same config the vps1 daemon runs (packaged default + sensors.ebpf.enabled).
# Host-wide by design (the profile measures the unscoped pipeline): strip any scope line.
grep -v '^[[:space:]]*scope:[[:space:]]' "${LOADPROF_CONFIG:-/etc/xhelix/xhelix.yaml}" > "$output/xhelix.yaml"
chmod 0444 "$output/xhelix.yaml"
