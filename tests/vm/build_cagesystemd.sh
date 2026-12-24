#!/bin/sh
# Build the systemd-guest proof fixture (workload-cage design, proof item V3).
# Uses the production egressguard ELF. The runner copies the HOST's installed
# systemd into the private initramfs; nothing is downloaded and nothing on the
# host is started, loaded or changed.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
bash tests/vm/build_egressguard.sh
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-cagesystemd" ./tests/vm/cagesystemd
# The real daemon, for the live learning-key demo (V4): the workload's own
# processes must be filed under workload:<name> by the production pipeline.
test -f dist/bpf/xhelix-progs.o || { echo 'run make ebpf first'; exit 2; }
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$output/xhelix" ./cmd/xhelix
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$output/xhelixctl" ./cmd/xhelixctl
install -m 0444 dist/bpf/xhelix-progs.o "$output/xhelix-progs.o"
# Same config the vps1 daemon runs (packaged default + sensors.ebpf.enabled).
# The scope setting is stripped: V4 needs a host-wide daemon and V5 adds its own
# scope line, whatever the host's live config says.
grep -v '^[[:space:]]*scope:[[:space:]]' "${CAGESYSTEMD_CONFIG:-/etc/xhelix/xhelix.yaml}" > "$output/xhelix-default.yaml"
chmod 0444 "$output/xhelix-default.yaml"
