#!/bin/sh
# Guest-only BPF-LSM qualification. The fixture refuses to run on the host.
if [ "$$" != 1 ]; then echo 'REFUSED: disposable guest PID 1 required' >&2; exit 125; fi
export PATH=/bin:/sbin:/usr/sbin LC_ALL=C
mount -t proc proc /proc || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in *' xhelix_vm_bpflsm=1 '*) ;; *) echo 'REFUSED: missing BPF-LSM VM token'; exec /bin/busybox poweroff -f ;; esac
mount -t sysfs sysfs /sys || exec /bin/busybox poweroff -f
mount -t devtmpfs devtmpfs /dev || exec /bin/busybox poweroff -f
mkdir -p /sys/fs/bpf /sys/kernel/security || exec /bin/busybox poweroff -f
mount -t bpf bpffs /sys/fs/bpf || exec /bin/busybox poweroff -f
mount -t securityfs securityfs /sys/kernel/security || exec /bin/busybox poweroff -f
mkdir -p /run /tmp
mount -t tmpfs tmpfs /run || exec /bin/busybox poweroff -f
mount -t tmpfs tmpfs /tmp || exec /bin/busybox poweroff -f
ifconfig lo up || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in *' xhelix_vm_bpflsm_disabled=1 '*) /usr/local/bin/vm-bpflsm --expect-disabled ;; *) /usr/local/bin/vm-bpflsm ;; esac
status=$?
if [ "$status" != 0 ]; then echo XHELIX_VM_BPFLSM_RESULT=FAIL; fi
sync
poweroff -f
while :; do sleep 1; done
