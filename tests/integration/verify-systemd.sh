#!/bin/sh
# CI usage after make build: sh tests/integration/verify-systemd.sh [binary]
# Verification only: never installs a unit, invokes the daemon, or calls systemctl.
# Substitute the checkout executable for the installed ExecStart path in a
# temporary copy; retain every argument and other setting from the shipped unit.
set -eu

task_repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
task_binary=$(realpath -e -- "${1:-$task_repo/xhelix}")
if [ ! -f "$task_binary" ] || [ ! -x "$task_binary" ]; then
    printf '%s\n' "Expected a built executable: $task_binary" >&2
    exit 1
fi
# These characters require additional systemd quoting; normal CI checkout
# paths (including spaces) work without weakening the executable check.
case "$task_binary" in
    *'"'*|*'\'*|*'%'*)
        printf '%s\n' 'Unsupported quote, backslash, or specifier in executable path' >&2
        exit 1 ;;
esac
command -v systemd-analyze >/dev/null
task_fixture_dir=$(mktemp -d /tmp/xhelix-systemd-verify.XXXXXX)
task_fixture=$task_fixture_dir/xhelix.service
trap 'rm -f -- "$task_fixture"; rmdir -- "$task_fixture_dir"' EXIT
trap 'exit 1' HUP INT TERM
export XHELIX_UNIT_VERIFY_BINARY="$task_binary"
awk '
BEGIN { prefix = "ExecStart=/usr/local/bin/xhelix"; count = 0 }
index($0, prefix " ") == 1 {
    printf "ExecStart=\"%s\"%s\n", ENVIRON["XHELIX_UNIT_VERIFY_BINARY"], substr($0, length(prefix) + 1)
    count++
    next
}
{ print }
END { if (count != 1) exit 1 }
' "$task_repo/packaging/deb/etc/systemd/system/xhelix.service" > "$task_fixture"
systemd-analyze --generators=no verify "$task_fixture"
printf '%s\n' "PASS: shipped xhelix.service verified with checkout executable $task_binary"
