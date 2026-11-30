#!/bin/sh
# Build the Phase L2.5 DNS-capture regression guest fixture and stage the fresh
# production sensor ELF (xhelix-progs.o). This does not load or attach BPF on
# the build host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
# Reuse the egressguard build script's private scratch setup + validation.
bash tests/vm/build_egressguard.sh
test -f dist/bpf/xhelix-progs.o || { echo 'run make ebpf first'; exit 2; }
readelf -h dist/bpf/xhelix-progs.o | grep -q 'Machine:.*Linux BPF'
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-dnscapture" ./tests/vm/dnscapture
install -m 0444 dist/bpf/xhelix-progs.o "$output/xhelix-progs.o"
