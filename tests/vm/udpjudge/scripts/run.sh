#!/bin/bash
# Run from the repo root. Builds, ships to VM 154 under its lock, runs the UDP
# judge differential and prints the table. Needs a release deb deployed on the
# VM (scripts/testvm.sh deploy 154). Env UDPJUDGE_MODE=probe1 only measures the
# kernel (step 1); default runs the full shadow-vs-kernel table.
set -euo pipefail
OUT=${UDPJUDGE_OUT:-/tmp}
CGO_ENABLED=0 go build -tags xhelix_vm -o "$OUT/udpjudge" ./tests/vm/udpjudge
CGO_ENABLED=0 go build -trimpath -tags xhelix_vm -o "$OUT/xhelix_vm" ./cmd/xhelix
T="flock /tmp/xhelix-vm-154.lock scripts/testvm.sh ssh 154"
# setup.sh and cleanup.sh reuse the names /tmp/xhelix_vm and /tmp/udpjudge
for f in udpjudge xhelix_vm; do $T "cat > /tmp/$f" < "$OUT/$f"; done
$T 'bash -s' < tests/vm/udpjudge/scripts/setup.sh
$T 'sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_UDPJUDGE=1 /usr/local/bin/udpjudge' | tee "$OUT/udpjudge_run.txt" || true
$T 'bash -s' < tests/vm/udpjudge/scripts/cleanup.sh
