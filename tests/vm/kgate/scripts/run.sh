#!/bin/bash
# Operator-side driver (run from the repo root). Builds, ships to VM 153 under
# its lock, runs the differential test and prints the table. Needs a release
# deb of the same commit already deployed on the VM (scripts/testvm.sh deploy 153).
set -euo pipefail
OUT=${KGATE_OUT:-/tmp}
CGO_ENABLED=0 go build -tags xhelix_vm -o "$OUT/kgate" ./tests/vm/kgate
CGO_ENABLED=0 go build -trimpath -tags xhelix_vm -o "$OUT/xhelix_vm" ./cmd/xhelix
T="flock /tmp/xhelix-vm-153.lock scripts/testvm.sh ssh 153"
for f in kgate xhelix_vm; do $T "cat > /tmp/$f" < "$OUT/$f"; done
$T 'bash -s' < tests/vm/kgate/scripts/setup.sh
$T 'sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_KGATE=1 /usr/local/bin/kgate' | tee "$OUT/kgate_run.txt"
$T 'bash -s' < tests/vm/kgate/scripts/cleanup.sh
