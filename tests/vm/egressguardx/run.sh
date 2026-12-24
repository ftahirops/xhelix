#!/bin/bash
# Build and run the egressguardx proof on a disposable test VM (never on the dev host).
#   tests/vm/egressguardx/run.sh <vm-id> phase1      build, ship, run phase 1 (arm, inbound, replace, restart)
#   tests/vm/egressguardx/run.sh <vm-id> afterreboot run phase 2 (after `sudo reboot` of the VM): Reconcile + disarm
# Needs make ebpf first (dist/bpf/xhelix-egressguard.o). Uses the same jump host as scripts/testvm.sh.
set -euo pipefail
cd "$(dirname "$0")/../../.."
id="${1:?vm id}"; phase="${2:?phase1|afterreboot}"
OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -J "${XHELIX_TESTVM_JUMP:-root@135.181.79.58:22000}")
HOST="ubuntu@192.168.168.$id"
out="$(mktemp -d)"
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$out/xegx" ./tests/vm/egressguardx
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$out/xhelixctl" ./cmd/xhelixctl
scp -q "${OPTS[@]}" "$out/xegx" "$out/xhelixctl" dist/bpf/xhelix-egressguard.o "$HOST:/tmp/"
ssh "${OPTS[@]}" "$HOST" 'sudo mkdir -p /opt/xegx /usr/lib/xhelix && sudo install -m 0755 /tmp/xegx /opt/xegx/xegx &&
  sudo install -m 0644 /tmp/xhelix-egressguard.o /usr/lib/xhelix/xhelix-egressguard.o && sudo install -m 0755 /tmp/xhelixctl /usr/local/bin/xhelixctl'
arg=""; [ "$phase" = afterreboot ] && arg="afterreboot"
exec ssh "${OPTS[@]}" "$HOST" "sudo systemd-run --quiet --wait --pipe --collect -E XHELIX_DISPOSABLE_EGRESSGUARDX=1 /opt/xegx/xegx $arg"
