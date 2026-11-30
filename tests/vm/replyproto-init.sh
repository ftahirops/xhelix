#!/bin/sh
# Guest-only caged-server reply go/no-go entrypoint; never run this on the host.
if [ "$$" != 1 ]; then echo 'REFUSED: disposable guest PID 1 required' >&2; exit 125; fi
export PATH=/bin:/sbin:/usr/sbin LC_ALL=C XHELIX_DISPOSABLE_REPLYPROTO=1
mount -t proc proc /proc || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in *' xhelix_vm_replyproto=1 '*) ;; *) echo 'REFUSED: missing VM token'; exec /bin/busybox poweroff -f ;; esac
mount -t sysfs sysfs /sys || exec /bin/busybox poweroff -f
mount -t devtmpfs devtmpfs /dev || exec /bin/busybox poweroff -f
mkdir -p /sys/fs/bpf || exec /bin/busybox poweroff -f
mount -t bpf bpffs /sys/fs/bpf || exec /bin/busybox poweroff -f
mkdir -p /run /tmp /sys/fs/cgroup
mount -t tmpfs tmpfs /run || exec /bin/busybox poweroff -f
mount -t tmpfs tmpfs /tmp || exec /bin/busybox poweroff -f
mkdir -p /run/xhelix-runtime
chmod 0755 /run/xhelix-runtime
mount -t cgroup2 cgroup2 /sys/fs/cgroup || exec /bin/busybox poweroff -f
ifconfig lo up || exec /bin/busybox poweroff -f
/usr/local/bin/vm-replyproto
status=$?
if [ "$status" != 0 ]; then echo XHELIX_VM_REPLYPROTO_RESULT=FAIL; fi
sync
poweroff -f
while :; do sleep 1; done
