#!/bin/sh
if [ "$$" != 1 ]; then echo REFUSED_guest_PID1_required; exit 125; fi
export PATH=/bin:/sbin:/usr/sbin LC_ALL=C
mount -t proc proc /proc || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in *' xhelix_vm_preflight=1 '*) ;; *) exec /bin/busybox poweroff -f ;; esac
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mkdir -p /run /tmp /sys/kernel/security /sys/fs/cgroup /var/log
mount -t tmpfs tmpfs /run
mount -t tmpfs tmpfs /tmp
chmod 1777 /tmp
mount -t securityfs securityfs /sys/kernel/security
mount -t cgroup2 cgroup2 /sys/fs/cgroup
export XHELIX_DISPOSABLE_KERNEL=1
if /usr/sbin/apparmor_parser --skip-cache --abort-on-error /etc/xhelix-vm/functional.apparmor && printf Y >/sys/module/apparmor/parameters/lock_policy; then
    /usr/local/bin/vm-fixture
    status=$?
else
    status=1
fi
if [ "$status" != 0 ]; then echo XHELIX_VM_FUNCTIONAL_RESULT=FAIL; fi
sync
poweroff -f
while :; do sleep 1; done
