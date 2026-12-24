#!/bin/bash
# Access to the disposable xhelix test VMs on the Proxmox host (2026-12-24).
#
#   scripts/testvm.sh ssh    <150..155> [command...]
#   scripts/testvm.sh deploy <150..155> [path/to/xhelix_*.deb]   install a package, keep the config
#   scripts/testvm.sh health <150..155>                         xhelixctl health on the VM
#
# 150 xhelix-test-1  the LONG RUN (a real app learning, then a 7-day shadow soak).
#                    Do not restart its daemon: a restart makes a learning window incomplete.
# 151 xhelix-test-2  feature and destructive tests; also a seccomp+landlock enforce soak
#                    (keep hardening.seccomp/landlock mode: enforce in its config).
# 152..155           one VM per parallel build agent (2 GB each): 152 egressguard,
#                    153 containers, 154 kernel/queues, 155 kernel scope fixes.
#                    Never share a VM between agents.
#
# Only these two IDs are accepted. The other VMs on that hypervisor (xgs-*, vm,
# vps2..4) belong to other projects and are never touched. Nothing here is run
# against the development host or vps1.
set -euo pipefail

JUMP="${XHELIX_TESTVM_JUMP:-root@135.181.79.58:22000}"
OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new)

cmd="${1:-}"; id="${2:-}"; shift 2 2>/dev/null || true
case "$id" in
  150|151|152|153|154|155) ;;
  *) echo "usage: $0 {ssh|deploy|health} {150..155} [...]  (only the xhelix test VMs are allowed)" >&2; exit 2 ;;
esac
HOST="ubuntu@192.168.168.$id"

case "$cmd" in
  ssh)    exec ssh "${OPTS[@]}" -J "$JUMP" "$HOST" "$@" ;;
  health) exec ssh "${OPTS[@]}" -J "$JUMP" "$HOST" 'sudo xhelixctl health' ;;
  deploy)
    deb="${1:-$(dirname "$0")/../dist/xhelix_0.0.2_amd64.deb}"
    [ -f "$deb" ] || { echo "no package at $deb (run: make deb)" >&2; exit 2; }
    scp -q "${OPTS[@]}" -J "$JUMP" "$deb" "$HOST:/tmp/xhelix.deb"
    # dpkg keeps the edited config; prerm only stops (never disables) on upgrade.
    ssh "${OPTS[@]}" -J "$JUMP" "$HOST" 'sudo dpkg -i /tmp/xhelix.deb 2>&1 | tail -2; xhelix version | head -1; echo "enabled=$(systemctl is-enabled xhelix) active=$(systemctl is-active xhelix)"'
    ;;
  *) echo "unknown command '$cmd'" >&2; exit 2 ;;
esac
