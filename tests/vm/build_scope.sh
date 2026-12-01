#!/bin/sh
# Build the scoped-collection proof fixture (plan M1 / proof P1) and stage the
# fresh production sensor ELF. Never loads or attaches BPF on the build host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
bash tests/vm/build_egressguard.sh
test -f dist/bpf/xhelix-progs.o || { echo 'run make ebpf first'; exit 2; }
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-scope" ./tests/vm/scope
install -m 0444 dist/bpf/xhelix-progs.o "$output/xhelix-progs.o"
