#!/bin/sh
# Guest-only systemd boot for the workload-cage V3 proof; never run on the host.
if [ "$$" != 1 ]; then echo 'REFUSED: disposable guest PID 1 required' >&2; exit 125; fi
export PATH=/bin:/sbin:/usr/sbin:/usr/bin LC_ALL=C
mount -t proc proc /proc || exec /bin/busybox poweroff -f
case " $(cat /proc/cmdline) " in *' xhelix_vm_cagesystemd=1 '*) ;; *) echo 'REFUSED: missing VM token'; exec /bin/busybox poweroff -f ;; esac
mount -t sysfs sysfs /sys || exec /bin/busybox poweroff -f
mount -t devtmpfs devtmpfs /dev || exec /bin/busybox poweroff -f
# A full host has this from sys-kernel-tracing.mount; the exec tracepoint needs it.
mount -t tracefs tracefs /sys/kernel/tracing || exec /bin/busybox poweroff -f
ifconfig lo up || exec /bin/busybox poweroff -f
# Hand over to the host's own systemd as PID 1. It mounts /run, cgroup2 and bpffs.
exec /usr/lib/systemd/systemd --log-target=console --log-level=notice --show-status=false --default-standard-output=null
echo XHELIX_VM_CAGESYSTEMD_RESULT=FAIL
exec /bin/busybox poweroff -f
