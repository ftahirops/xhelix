#!/bin/bash
# Package upgrade / rollback test on a disposable xhelix test VM.
#
#   flock /tmp/vm151.lock scripts/test-upgrade.sh OLD.deb NEW.deb [151]
#
# 1. install OLD, enable the daemon, register a workload, create a cage state dir
# 2. upgrade to NEW: daemon must stay enabled and active, config and state intact
# 3. roll back to OLD (dpkg downgrade): daemon must still start, state still intact
#
# The VM's /etc/xhelix/xhelix.yaml is kept (dpkg --force-confold) and must be
# byte-identical before and after (so e.g. seccomp/landlock enforce lines survive).
# Runs through scripts/testvm.sh, so only the two xhelix test VMs are reachable.
# Use 151 (feature/destructive tests), never 150 (the long run: do not restart it).
set -euo pipefail

old="${1:?usage: $0 OLD.deb NEW.deb [151]}"; new="${2:?usage: $0 OLD.deb NEW.deb [151]}"; id="${3:-151}"
[ "$id" = 151 ] || { echo "test-upgrade: refusing VM $id (only 151: restarting 150 breaks its learning window)" >&2; exit 2; }
[ -f "$old" ] && [ -f "$new" ] || { echo "test-upgrade: package not found" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
vm() { "$here/testvm.sh" ssh "$id" "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

JUMP="${XHELIX_TESTVM_JUMP:-root@135.181.79.58:22000}"
OPTS=(-o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new)
scp -q "${OPTS[@]}" -J "$JUMP" "$old" "ubuntu@192.168.168.$id:/tmp/xhelix-old.deb"
scp -q "${OPTS[@]}" -J "$JUMP" "$new" "ubuntu@192.168.168.$id:/tmp/xhelix-new.deb"

install() { vm "sudo dpkg --force-confold -i $1 2>&1 | tail -3"; }
state() { vm 'echo "enabled=$(systemctl is-enabled xhelix) active=$(systemctl is-active xhelix)"'; }
want_up() {
  local s i
  for i in 1 2 3 4 5 6; do s="$(state)"; [ "$s" = "enabled=enabled active=active" ] && break; sleep 5; done
  [ "$s" = "enabled=enabled active=active" ] || fail "$1: daemon is '$s'"
  ok "$1: daemon enabled and active"
}

vname() { vm "dpkg-deb -f $1 Version"; }
oldv="$(vname /tmp/xhelix-old.deb)"; newv="$(vname /tmp/xhelix-new.deb)"
[ "$oldv" != "$newv" ] || fail "OLD and NEW have the same version $oldv"
echo "old=$oldv new=$newv"

# 1. install OLD and create state.
install /tmp/xhelix-old.deb
vm 'sudo systemctl enable --now xhelix xhelix-health.timer && sudo mkdir -p /etc/xhelix/workloads.d'
vm 'sudo xhelixctl cage workload remove upgtest >/dev/null 2>&1 || true; sudo xhelixctl cage workload add --name upgtest --kind systemd --unit upgtest.service >/dev/null'
vm 'sudo mkdir -p /var/lib/xhelix/cage'
vm 'sudo systemctl restart xhelix'
want_up "old installed"
cfg0="$(vm 'sudo sha256sum /etc/xhelix/xhelix.yaml /etc/xhelix/workloads.d/upgtest.yaml')"
cage0="$(vm 'sudo ls -A /var/lib/xhelix/cage | sha256sum')"
echo "$cfg0" | grep -q upgtest.yaml || fail "workload registry file not created"

check_state() {
  [ "$(vm 'sudo sha256sum /etc/xhelix/xhelix.yaml /etc/xhelix/workloads.d/upgtest.yaml')" = "$cfg0" ] || fail "$1: config or workload registry changed"
  [ "$(vm 'sudo ls -A /var/lib/xhelix/cage | sha256sum')" = "$cage0" ] || fail "$1: cage state dir changed"
  vm 'sudo test -d /var/lib/xhelix/cage' || fail "$1: cage state dir gone"
  ok "$1: config, workload registry and cage dir intact"
}

# 2. upgrade.
install /tmp/xhelix-new.deb
[ "$(vm "dpkg-query -W -f='\${Version}' xhelix")" = "$newv" ] || fail "upgrade did not install $newv"
want_up "after upgrade"
vm 'for i in 1 2 3 4 5 6; do sudo xhelixctl health >/dev/null && exit 0; sleep 5; done; exit 1' || fail "after upgrade: xhelixctl health failed"
ok "after upgrade: xhelixctl health passes"
check_state "after upgrade"

# 3. rollback.
install /tmp/xhelix-old.deb
[ "$(vm "dpkg-query -W -f='\${Version}' xhelix")" = "$oldv" ] || fail "rollback did not install $oldv"
want_up "after rollback"
check_state "after rollback"

# Cleanup of what this test created (registry entry only).
vm 'sudo xhelixctl cage workload remove upgtest >/dev/null'
echo "PASS: upgrade $oldv -> $newv and rollback"
