#!/bin/sh
# Build the caged-server reply regression guest fixture (production egressguard ELF).
# This does not load or attach BPF on the build host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
# Reuse the egressguard build script's private scratch setup + production ELF staging.
bash tests/vm/build_egressguard.sh
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-replyproto" ./tests/vm/replyproto
