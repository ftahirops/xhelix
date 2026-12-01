#!/bin/sh
# Build the workload-cage proof fixture (design doc P6, proof items V1/V2/V5).
# Uses the production egressguard ELF. Never loads or attaches BPF on the host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
bash tests/vm/build_egressguard.sh
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-cageslice" ./tests/vm/cageslice
