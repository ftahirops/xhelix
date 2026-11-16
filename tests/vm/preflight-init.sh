#!/bin/sh
# This file is ONLY an initramfs /init for an isolated disposable VM.
# It refuses normal host execution before mounting or writing anything.
if [ "$$" != 1 ]; then
    echo 'REFUSED: VM preflight must run as guest PID 1' >&2
    exit 125
fi
export PATH=/bin:/sbin:/usr/sbin LC_ALL=C
mount -t proc proc /proc || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in
    *' xhelix_vm_preflight=1 '*) ;;
    *) echo 'REFUSED: missing disposable guest boot token'; exec /bin/busybox poweroff -f ;;
esac
failures=0
check_text() {
    path="$1" expected="$2"
    if [ ! -f "$path" ]; then
        echo "CHECK FAIL path=$path reason=missing"
        failures=$((failures + 1))
        return
    fi
    actual="$(cat "$path" 2>/dev/null)"
    if [ "$actual" = "$expected" ]; then
        echo "CHECK PASS path=$path value=$actual"
    else
        echo "CHECK FAIL path=$path expected=$expected actual=$actual"
        failures=$((failures + 1))
    fi
}
check_mount() {
    if mount -t "$1" "$1" "$2"; then
        echo "MOUNT PASS type=$1 target=$2"
    else
        echo "MOUNT FAIL type=$1 target=$2"
        failures=$((failures + 1))
    fi
}
echo XHELIX_VM_PREFLIGHT_BEGIN
uname -a
check_mount sysfs /sys
check_mount devtmpfs /dev
mkdir -p /run /tmp /sys/kernel/security /sys/fs/cgroup
check_mount tmpfs /run
check_mount tmpfs /tmp
chmod 1777 /tmp
check_mount securityfs /sys/kernel/security
check_mount cgroup2 /sys/fs/cgroup
if [ -s /sys/kernel/btf/vmlinux ]; then
    echo 'CHECK PASS guest_kernel_BTF=present'
else
    echo 'CHECK FAIL guest_kernel_BTF=missing'
    failures=$((failures + 1))
fi
echo "GUEST_LSMS=$(cat /sys/kernel/security/lsm 2>/dev/null)"
for lsm in apparmor bpf; do
    if tr ',' '\n' </sys/kernel/security/lsm | grep -qx "$lsm"; then
        echo "CHECK PASS lsm=$lsm"
    else
        echo "CHECK FAIL lsm=$lsm"
        failures=$((failures + 1))
    fi
done
check_text /sys/module/apparmor/parameters/enabled Y
check_text /sys/module/apparmor/parameters/mode enforce
check_text /sys/kernel/security/apparmor/.ns_level 0
check_text /sys/kernel/security/apparmor/.stacked no
check_text /sys/kernel/security/apparmor/.ns_stacked no
check_text /sys/kernel/security/apparmor/features/namespaces/mask userns_create
if mkdir /sys/fs/cgroup/xhelix-vm-preflight; then
    check_text /sys/fs/cgroup/xhelix-vm-preflight/cgroup.type domain
    if [ -f /sys/fs/cgroup/xhelix-vm-preflight/cgroup.kill ]; then
        echo 'CHECK PASS guest_exclusive_cgroup_kill=present'
    else
        echo 'CHECK FAIL guest_exclusive_cgroup_kill=missing'
        failures=$((failures + 1))
    fi
else
    echo 'CHECK FAIL guest_exclusive_cgroup=create_failed'
    failures=$((failures + 1))
fi
# All policy loading and the irreversible lock below happen in this VM only.
# This tiny fixture establishes API availability, not a production role policy.
if /usr/sbin/apparmor_parser --skip-cache --abort-on-error /etc/xhelix-vm/preflight.apparmor; then
    echo 'CHECK PASS guest_fixture_profile=loaded'
    profile_dir=''
    for name in /sys/kernel/security/apparmor/policy/profiles/*/name; do
        if [ "$(cat "$name" 2>/dev/null)" = xhelix_vm_preflight ]; then
            profile_dir="${name%/name}"
        fi
    done
    if [ -n "$profile_dir" ]; then
        echo "GUEST_PROFILE_DIRECTORY=$profile_dir"
        check_text "$profile_dir/name" xhelix_vm_preflight
        check_text "$profile_dir/mode" enforce
        digest="$(cat "$profile_dir/sha256" 2>/dev/null)"
        if [ "${#digest}" = 64 ] && echo "$digest" | grep -Eq '^[0-9a-f]{64}$'; then
            echo "CHECK PASS guest_profile_sha256=$digest"
        else
            echo "CHECK FAIL guest_profile_sha256=missing_or_invalid actual=$digest"
            echo "GUEST_PROFILE_FIELDS=$(ls "$profile_dir" 2>/dev/null)"
            failures=$((failures + 1))
        fi
    else
        echo 'CHECK FAIL guest_profile_introspection=missing'
        failures=$((failures + 1))
    fi
else
    echo 'CHECK FAIL guest_fixture_profile=load_failed'
    failures=$((failures + 1))
fi
if printf Y >/sys/module/apparmor/parameters/lock_policy; then
    echo 'CHECK PASS guest_policy_lock=written'
else
    echo 'CHECK FAIL guest_policy_lock=write_failed'
    failures=$((failures + 1))
fi
check_text /sys/module/apparmor/parameters/lock_policy Y
if /usr/sbin/apparmor_parser --replace --skip-cache --abort-on-error /etc/xhelix-vm/preflight.apparmor; then
    echo 'CHECK FAIL guest_locked_policy_replace=unexpectedly_allowed'
    failures=$((failures + 1))
else
    echo 'CHECK PASS guest_locked_policy_replace=denied'
fi
# There is no attempt to unlock or weaken a failed prerequisite.
echo "XHELIX_VM_PREFLIGHT_FAILURES=$failures"
if [ "$failures" = 0 ]; then
    echo XHELIX_VM_PREFLIGHT_RESULT=PASS
else
    echo XHELIX_VM_PREFLIGHT_RESULT=FAIL
fi
sync
poweroff -f
while :; do sleep 1; done
