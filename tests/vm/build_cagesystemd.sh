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
