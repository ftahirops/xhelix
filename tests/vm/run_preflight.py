#!/usr/bin/env python3
"""Bounded, network/disk/share-free disposable kernel feature preflight.

Builds a private initramfs from explicit installed files. QEMU runs as numeric
UID/GID 65534 with only the existing kvm supplemental group, zero capabilities,
NNP and its seccomp sandbox. No accounts, host mounts or policies are changed.
"""
import argparse
import fcntl
import grp
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

BASE = Path('/tmp/xhelix-native-vm')
SERIAL_LIMIT = 16 << 20
PAYLOAD_LIMIT = 256 << 20
ARTIFACT_LIMIT = 1 << 30
WALL_SECONDS = 15 * 60


def private_scratch():
    try:
        BASE.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = BASE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RuntimeError('scratch must be a private owned directory, never a symlink')
    return Path(tempfile.mkdtemp(prefix='preflight-', dir=BASE))


def digest_fd(fd):
    h = hashlib.sha256()
    offset = 0
    while True:
        data = os.pread(fd, 1 << 20, offset)
        if not data:
            return h.hexdigest()
        h.update(data)
        offset += len(data)


def sealed_input(path, maximum):
    source = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    descriptor = os.memfd_create('xhelix-private-vm-input', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        info = os.fstat(source)
        if not stat.S_ISREG(info.st_mode) or info.st_size <= 0 or info.st_size > maximum:
            raise RuntimeError('bounded regular VM input required')
        offset = 0
        while offset < info.st_size:
            data = os.pread(source, min(1 << 20, info.st_size - offset), offset)
            if not data:
                raise RuntimeError('VM input changed while copying')
            view = memoryview(data)
            while view:
                written = os.write(descriptor, view)
                view = view[written:]
            offset += len(data)
        os.fchown(descriptor, 65534, 65534)
        os.fchmod(descriptor, 0o400)
        fcntl.fcntl(descriptor, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise
    finally:
        os.close(source)


def build_initramfs(work, source, functional=False, egressguard=False, bpflsm=False, replyproto=False, lineage=False, dnscapture=False, loadprof=False, cageslice=False, cagesystemd=False, scope=False):
    root = work / 'rootfs'
    for name in ('bin', 'sbin', 'usr/sbin', 'lib/x86_64-linux-gnu', 'lib64',
                 'proc', 'sys', 'dev', 'run', 'tmp', 'etc/xhelix-vm'):
        (root / name).mkdir(parents=True, exist_ok=True)
    copies = {
        '/usr/bin/busybox': 'bin/busybox',
        '/usr/sbin/apparmor_parser': 'usr/sbin/apparmor_parser',
        '/lib/x86_64-linux-gnu/libc.so.6': 'lib/x86_64-linux-gnu/libc.so.6',
        '/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2': 'lib64/ld-linux-x86-64.so.2',
    }
    for src, target in copies.items():
        shutil.copyfile(src, root / target, follow_symlinks=True)
        (root / target).chmod(0o755)
    for applet in ('sh', 'mount', 'mkdir', 'chmod', 'cat', 'grep', 'tr', 'ls',
                   'uname', 'sync', 'poweroff', 'sleep', 'ifconfig', 'true', 'false'):
        (root / 'bin' / applet).symlink_to('busybox')
    init_name = 'scope-init.sh' if scope else 'cagesystemd-init.sh' if cagesystemd else 'cageslice-init.sh' if cageslice else 'loadprof-init.sh' if loadprof else 'dnscapture-init.sh' if dnscapture else 'lineage-init.sh' if lineage else ('replyproto-init.sh' if replyproto else ('bpflsm-init.sh' if bpflsm else ('egressguard-init.sh' if egressguard else ('functional-init.sh' if functional else 'preflight-init.sh'))))
    shutil.copyfile(source / init_name, root / 'init')
    (root / 'init').chmod(0o755)
    shutil.copyfile(source / 'preflight.apparmor', root / 'etc/xhelix-vm/preflight.apparmor')
    if functional:
        shutil.copyfile(source / 'functional.apparmor', root / 'etc/xhelix-vm/functional.apparmor')
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name in ('xhelix', 'xhelix-launch-helper', 'vm-fixture', 'vm-role-app'):
            shutil.copyfile(build / name, root / 'usr/local/bin' / name)
            (root / 'usr/local/bin' / name).chmod(0o755)
        shutil.copyfile(build / 'xhelix-taskprobe.o', root / 'usr/lib/xhelix/xhelix-taskprobe.o')
    if egressguard:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-egressguard', 'usr/local/bin/vm-egressguard', 0o755),
                ('xhelix-egressguard.o', 'usr/lib/xhelix/xhelix-egressguard.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if replyproto:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-replyproto', 'usr/local/bin/vm-replyproto', 0o755),
                ('xhelix-egressguard.o', 'usr/lib/xhelix/xhelix-egressguard.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if lineage:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-lineage', 'usr/local/bin/vm-lineage', 0o755),
                ('xhelix-progs.o', 'usr/lib/xhelix/xhelix-progs.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if scope:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-scope', 'usr/local/bin/vm-scope', 0o755),
                ('xhelix-progs.o', 'usr/lib/xhelix/xhelix-progs.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if cagesystemd:
        build_systemd_guest(root)
    if cageslice:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-cageslice', 'usr/local/bin/vm-cageslice', 0o755),
                ('xhelix-egressguard.o', 'usr/lib/xhelix/xhelix-egressguard.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if loadprof:
        build = BASE / 'build'
        for d in ('usr/local/bin', 'usr/lib/xhelix', 'etc/xhelix'):
            (root / d).mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-loadprof', 'usr/local/bin/vm-loadprof', 0o755),
                ('xhelix', 'usr/local/bin/xhelix', 0o755),
                ('xhelixctl', 'usr/local/bin/xhelixctl', 0o755),
                ('xhelix.yaml', 'etc/xhelix/xhelix.yaml', 0o444),
                ('xhelix-progs.o', 'usr/lib/xhelix/xhelix-progs.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if dnscapture:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-dnscapture', 'usr/local/bin/vm-dnscapture', 0o755),
                ('xhelix-progs.o', 'usr/lib/xhelix/xhelix-progs.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)
    if bpflsm:
        build = BASE / 'build'
        (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
        (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
        for name, target, mode in (
                ('vm-bpflsm', 'usr/local/bin/vm-bpflsm', 0o755),
                ('xhelix-lsm.o', 'usr/lib/xhelix/xhelix-lsm.o', 0o444)):
            shutil.copyfile(build / name, root / target)
            (root / target).chmod(mode)

    files = sorted(root.rglob('*'))
    payload_bytes = sum(p.lstat().st_size for p in files if p.is_file() and not p.is_symlink())
    if payload_bytes > PAYLOAD_LIMIT:
        raise RuntimeError('uncompressed initramfs payload exceeds 256 MiB')
    listing = b'\x00'.join(str(p.relative_to(root)).encode() for p in files) + b'\x00'
    image = work / 'initramfs.cpio.gz'
    with image.open('xb') as out, gzip.GzipFile(fileobj=out, mode='wb', mtime=0) as zipped:
        process = subprocess.Popen(['cpio', '--create', '--format=newc', '--quiet', '--null'],
                                   cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE)
        # The explicit payload is small; the cpio subprocess is bounded separately.
        try:
            archive, stderr = process.communicate(listing, timeout=30)
        except BaseException:
            process.kill()
            process.communicate(timeout=5)
            raise
        if process.returncode:
            raise RuntimeError('cpio failed: ' + stderr.decode(errors='replace')[:1024])
        if len(archive) > PAYLOAD_LIMIT:
            raise RuntimeError('cpio exceeds payload limit')
        zipped.write(archive)
    return image, payload_bytes


SYSTEMD_GUEST_BINARIES = ('/usr/lib/systemd/systemd', '/usr/lib/systemd/systemd-executor',
                          '/usr/bin/systemctl', '/usr/bin/systemd-run')
SYSTEMD_GUEST_UNITS = ('sysinit.target', 'basic.target', 'shutdown.target', 'sockets.target',
                       'timers.target', 'paths.target', 'slices.target', 'local-fs.target',
                       'swap.target', 'multi-user.target')
SYSTEMD_GUEST_PRIVATE_UNITS = {
    'xhelix-v3.target': '[Unit]\nDescription=workload-cage V3 proof\nDefaultDependencies=no\nRequires=xhelix-v3.service\nAfter=xhelix-v3.service\n',
    # The driver. Always powers the guest off, whatever its exit status.
    'xhelix-v3.service': ('[Unit]\nDescription=workload-cage V3 driver\nDefaultDependencies=no\n'
                          '[Service]\nType=oneshot\nEnvironment=XHELIX_DISPOSABLE_CAGESYSTEMD=1\n'
                          'StandardOutput=tty\nStandardError=tty\nTTYPath=/dev/console\nTimeoutStartSec=600\n'
                          "ExecStart=/bin/sh -c '/usr/local/bin/vm-cagesystemd || echo XHELIX_VM_CAGESYSTEMD_RESULT=FAIL; /bin/busybox sync; /bin/busybox poweroff -f'\n"),
    # The "apps": ordinary units, as an operator would have them.
    'app1.service': ('[Unit]\nDescription=V3 app (oneshot)\n[Service]\nType=oneshot\nUser=nobody\n'
                     'EnvironmentFile=/run/v3/env\nExecStart=/usr/local/bin/vm-cagesystemd probe\n'),
    'app-long.service': ('[Unit]\nDescription=V3 app (long running)\n[Service]\nType=exec\nUser=nobody\n'
                         'EnvironmentFile=/run/v3/env\nExecStart=/usr/local/bin/vm-cagesystemd probe-sleep\n'),
    # Guard 1: a slice unit file that refuses a manual stop.
    'xhelix-app3.slice': '[Unit]\nDescription=V3 guarded cage slice\nRefuseManualStop=yes\n',
    'app3.service': ('[Unit]\nDescription=V3 app in a stop-refusing slice\n[Service]\nType=oneshot\nUser=nobody\n'
                     'EnvironmentFile=/run/v3/env\nExecStart=/usr/local/bin/vm-cagesystemd probe\n'),
    'app4.service': ('[Unit]\nDescription=V3 app with a fail-closed start gate\n[Service]\nType=oneshot\nUser=nobody\n'
                     'EnvironmentFile=/run/v3/env\nExecStart=/usr/local/bin/vm-cagesystemd probe\n'),
    'app2.service': ('[Unit]\nDescription=V3 second app (enrolled, not armed)\n[Service]\nType=oneshot\nUser=nobody\n'
                     'EnvironmentFile=/run/v3/env\nExecStart=/usr/local/bin/vm-cagesystemd probe\n'),
}
# The ONLY change the design makes to an existing unit: one drop-in line.
SYSTEMD_GUEST_DROPINS = {
    'app1.service': 'xhelix-app1.slice', 'app-long.service': 'xhelix-app1.slice',
    'app2.service': 'xhelix-app2.slice', 'app3.service': 'xhelix-app3.slice',
    'app4.service': 'xhelix-app4.slice',
}
# Guard 2: a start gate in the same drop-in. The unit does not start unless the
# slice it is about to run in is the one that was armed (fail closed).
SYSTEMD_GUEST_GATES = {
    'app3.service': '/xhelix.slice/xhelix-app3.slice', 'app4.service': '/xhelix.slice/xhelix-app4.slice',
}


def build_systemd_guest(root):
    """Copy the host's installed systemd (binaries + resolved shared libraries)
    and a minimal unit set into the guest rootfs. Read-only on the host."""
    build = BASE / 'build'
    needed = set()
    for binary in SYSTEMD_GUEST_BINARIES:
        listing = subprocess.run(['ldd', binary], check=True, capture_output=True, text=True, timeout=30).stdout
        for line in listing.splitlines():
            parts = line.split()
            if '=>' in parts and len(parts) >= 3 and parts[2].startswith('/'):
                needed.add(parts[2])
        needed.add(binary)
    for path in sorted(needed):
        target = root / path.lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            shutil.copyfile(path, target, follow_symlinks=True)
            target.chmod(0o755)
    for applet in ('systemctl', 'systemd-run'):
        link = root / 'bin' / applet
        if not link.exists():
            link.symlink_to('/usr/bin/' + applet)
    units = root / 'usr/lib/systemd/system'
    units.mkdir(parents=True, exist_ok=True)
    for name in SYSTEMD_GUEST_UNITS:
        shutil.copyfile(Path('/usr/lib/systemd/system') / name, units / name, follow_symlinks=True)
    etc = root / 'etc/systemd/system'
    etc.mkdir(parents=True, exist_ok=True)
    for name, text in SYSTEMD_GUEST_PRIVATE_UNITS.items():
        (etc / name).write_text(text)
    (etc / 'default.target').symlink_to('xhelix-v3.target')
    for unit, slice_name in SYSTEMD_GUEST_DROPINS.items():
        dropin = etc / (unit + '.d')
        dropin.mkdir()
        text = '[Service]\nSlice=' + slice_name + '\n'
        if unit in SYSTEMD_GUEST_GATES:
            text += 'ExecCondition=+/usr/local/bin/vm-cagesystemd verify-armed ' + SYSTEMD_GUEST_GATES[unit] + '\n'
        (dropin / 'xhelix.conf').write_text(text)
    (root / 'etc/passwd').write_text('root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n')
    (root / 'etc/group').write_text('root:x:0:\nnogroup:x:65534:\n')
    (root / 'etc/machine-id').write_text('0123456789abcdef0123456789abcdef\n')
    (root / 'etc/os-release').write_text('ID=xhelix-vm\nNAME="xhelix disposable guest"\n')
    for name in ('var', 'root', 'usr/bin'):
        (root / name).mkdir(parents=True, exist_ok=True)
    (root / 'usr/local/bin').mkdir(parents=True, exist_ok=True)
    (root / 'usr/lib/xhelix').mkdir(parents=True, exist_ok=True)
    (root / 'etc/xhelix').mkdir(parents=True, exist_ok=True)
    for name, target, mode in (
            ('vm-cagesystemd', 'usr/local/bin/vm-cagesystemd', 0o755),
            ('xhelix', 'usr/local/bin/xhelix', 0o755),
            ('xhelixctl', 'usr/local/bin/xhelixctl', 0o755),
            ('xhelix-progs.o', 'usr/lib/xhelix/xhelix-progs.o', 0o444),
            ('xhelix-default.yaml', 'etc/xhelix/xhelix.yaml', 0o444),
            ('xhelix-egressguard.o', 'usr/lib/xhelix/xhelix-egressguard.o', 0o444)):
        shutil.copyfile(build / name, root / target)
        (root / target).chmod(mode)


def qemu_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (ARTIFACT_LIMIT, ARTIFACT_LIMIT))
    resource.setrlimit(resource.RLIMIT_CPU, (WALL_SECONDS, WALL_SECONDS))
    resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    resource.setrlimit(resource.RLIMIT_AS, (6 << 30, 6 << 30))


def stop_owned(process):
    if process.poll() is not None:
        return
    if os.getpgid(process.pid) != process.pid:
        raise RuntimeError('refusing to signal an unowned process group')
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def qemu_identity(process):
    for _ in range(100):
        if process.poll() is not None:
            return None
        try:
            comm = Path(f'/proc/{process.pid}/comm').read_text().strip()
            fields = {}
            for line in Path(f'/proc/{process.pid}/status').read_text().splitlines():
                key, _, value = line.partition(':')
                if key in ('Uid', 'Gid', 'Groups', 'CapEff', 'CapPrm', 'CapBnd', 'NoNewPrivs'):
                    fields[key] = value.strip()
            if comm.startswith('qemu'):
                if fields.get('Uid', '').split() != ['65534'] * 4 or fields.get('NoNewPrivs') != '1':
                    raise RuntimeError('QEMU did not enter the required unprivileged identity')
                if any(int(fields.get(key, '1'), 16) != 0 for key in ('CapEff', 'CapPrm', 'CapBnd')):
                    raise RuntimeError('QEMU retained capabilities')
                return fields
        except FileNotFoundError:
            pass
        time.sleep(0.01)
    raise RuntimeError('could not verify QEMU unprivileged identity')


def run(kernel, functional=False, egressguard=False, bpflsm=False, bpflsm_disabled=False, replyproto=False, lineage=False, dnscapture=False, loadprof=False, cageslice=False, cagesystemd=False, scope=False):
    if os.geteuid() != 0:
        raise RuntimeError('root build/controller needed to read installed kernel; QEMU itself drops privilege')
    source = Path(__file__).resolve().parent
    work = private_scratch()
    print(f'ARTIFACT_DIRECTORY={work}', flush=True)
    if sum((functional, egressguard, bpflsm, bpflsm_disabled, replyproto, lineage, dnscapture, loadprof, cageslice, cagesystemd, scope)) > 1:
        raise RuntimeError('select only one guest fixture mode')
    if bpflsm_disabled:
        bpflsm = True
    image, payload = build_initramfs(work, source, functional, egressguard, bpflsm, replyproto, lineage, dnscapture, loadprof, cageslice, cagesystemd, scope)
    kernel_fd = sealed_input(kernel, 64 << 20)
    image_fd = sealed_input(image, PAYLOAD_LIMIT)
    process = None
    metadata = {'kernel': str(kernel), 'kernel_sha256': digest_fd(kernel_fd),
                'initramfs_sha256': digest_fd(image_fd), 'payload_bytes': payload,
                'guest_cpus': 2, 'guest_memory_mib': 2048, 'wall_seconds_limit': WALL_SECONDS,
                'serial_bytes_limit': SERIAL_LIMIT, 'network': False,
                'host_disks_or_shares': False, 'functional_fixture': functional,
                'egressguard_fixture': egressguard, 'bpflsm_fixture': bpflsm,
                'bpflsm_disabled_fixture': bpflsm_disabled, 'replyproto_fixture': replyproto,
                'lineage_fixture': lineage, 'dnscapture_fixture': dnscapture}
    if lineage:
        metadata['payload_sha256'] = {
            'guest_fixture': hashlib.sha256((work/'rootfs/usr/local/bin/vm-lineage').read_bytes()).hexdigest(),
            'sensor_object': hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-progs.o').read_bytes()).hexdigest(),
        }
    if dnscapture:
        metadata['payload_sha256'] = {
            'guest_fixture': hashlib.sha256((work/'rootfs/usr/local/bin/vm-dnscapture').read_bytes()).hexdigest(),
            'sensor_object': hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-progs.o').read_bytes()).hexdigest(),
        }
    if replyproto:
        metadata['payload_sha256'] = {
            'guest_fixture': hashlib.sha256((work/'rootfs/usr/local/bin/vm-replyproto').read_bytes()).hexdigest(),
            'egressguard_object': hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-egressguard.o').read_bytes()).hexdigest(),
        }
    if functional:
        metadata['payload_sha256'] = {}
        for name in ('xhelix', 'xhelix-launch-helper', 'vm-fixture', 'vm-role-app'):
            metadata['payload_sha256'][name] = hashlib.sha256((work/'rootfs/usr/local/bin'/name).read_bytes()).hexdigest()
        metadata['payload_sha256']['taskprobe_object'] = hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-taskprobe.o').read_bytes()).hexdigest()
        metadata['payload_sha256']['role_profile_source'] = hashlib.sha256((work/'rootfs/etc/xhelix-vm/functional.apparmor').read_bytes()).hexdigest()
    if egressguard:
        metadata['payload_sha256'] = {
            'guest_fixture': hashlib.sha256((work/'rootfs/usr/local/bin/vm-egressguard').read_bytes()).hexdigest(),
            'egressguard_object': hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-egressguard.o').read_bytes()).hexdigest(),
        }
    if bpflsm:
        metadata['payload_sha256'] = {
            'guest_fixture': hashlib.sha256((work/'rootfs/usr/local/bin/vm-bpflsm').read_bytes()).hexdigest(),
            'lsm_object': hashlib.sha256((work/'rootfs/usr/lib/xhelix/xhelix-lsm.o').read_bytes()).hexdigest(),
        }
    start = time.monotonic()
    try:
        kvm = os.open('/dev/kvm', os.O_RDWR | os.O_CLOEXEC)
        try:
            if fcntl.ioctl(kvm, 0xAE00, 0) != 12:
                raise RuntimeError('unsupported KVM API version')
        finally:
            os.close(kvm)
        kvm_gid = grp.getgrnam('kvm').gr_gid
        command = ['setpriv', '--reuid=65534', '--regid=65534', f'--groups={kvm_gid}',
                   '--bounding-set=-all', '--inh-caps=-all', '--ambient-caps=-all', '--no-new-privs',
                   'qemu-system-x86_64', '-no-user-config', '-nodefaults',
                   '-machine', 'q35,accel=kvm', '-cpu', 'host', '-smp', '2', '-m', '2048',
                   '-display', 'none', '-serial', 'stdio', '-monitor', 'none', '-parallel', 'none',
                   '-nic', 'none', '-no-reboot',
                   '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
                   '-kernel', f'/proc/self/fd/{kernel_fd}', '-initrd', f'/proc/self/fd/{image_fd}',
                   '-append', ('console=ttyS0 rdinit=/init apparmor=1 apparmor.mode=enforce ' +
                               ('lsm=landlock,lockdown,yama,integrity,apparmor cgroup_no_v1=all ' if bpflsm_disabled else
                                'lsm=landlock,lockdown,yama,integrity,apparmor,bpf cgroup_no_v1=all ') +
                               ('xhelix_vm_scope=1' if scope else 'xhelix_vm_cagesystemd=1' if cagesystemd else 'xhelix_vm_cageslice=1' if cageslice else 'xhelix_vm_loadprof=1' if loadprof else 'xhelix_vm_dnscapture=1' if dnscapture else 'xhelix_vm_lineage=1' if lineage else ('xhelix_vm_replyproto=1' if replyproto else ('xhelix_vm_bpflsm=1' if bpflsm else ('xhelix_vm_egressguard=1' if egressguard else 'xhelix_vm_preflight=1')))) +
                               (' xhelix_vm_bpflsm_disabled=1' if bpflsm_disabled else '') +
                               ' oops=panic panic=-1')]
        metadata['command'] = command
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, cwd='/', env={'PATH': '/usr/bin:/bin'},
                                   pass_fds=(kernel_fd, image_fd), start_new_session=True,
                                   preexec_fn=qemu_limits)
        (work / 'qemu.pid').write_text(str(process.pid) + '\n')
        print(f'OWNED_QEMU_PID={process.pid}', flush=True)
        metadata['qemu_pid'] = process.pid
        metadata['qemu_identity'] = qemu_identity(process)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        count = 0
        reason = None
        with (work / 'serial.log').open('xb') as serial:
            while True:
                remaining = WALL_SECONDS - (time.monotonic() - start)
                if remaining <= 0:
                    reason = 'wall_limit'
                    stop_owned(process)
                    break
                ready = selector.select(timeout=min(1, remaining))
                if ready:
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    allowed = min(len(chunk), SERIAL_LIMIT - count)
                    serial.write(chunk[:allowed]); serial.flush()
                    count += allowed
                    if allowed < len(chunk) or count >= SERIAL_LIMIT:
                        reason = 'serial_limit'
                        stop_owned(process)
                        break
                elif process.poll() is not None:
                    # Drain the pipe through the next readable/EOF iteration.
                    continue
        process.wait(timeout=10)
        metadata['qemu_exit'] = process.returncode
        metadata['stop_reason'] = reason
        metadata['serial_bytes'] = count
        serial = (work / 'serial.log').read_bytes()
        marker = (b'XHELIX_VM_SCOPE_RESULT=' if scope else b'XHELIX_VM_CAGESYSTEMD_RESULT=' if cagesystemd else b'XHELIX_VM_CAGESLICE_RESULT=' if cageslice else b'XHELIX_VM_LOADPROF_RESULT=' if loadprof else b'XHELIX_VM_DNSCAPTURE_RESULT=' if dnscapture else b'XHELIX_VM_LINEAGE_RESULT=' if lineage else (b'XHELIX_VM_REPLYPROTO_RESULT=' if replyproto else (b'XHELIX_VM_BPFLSM_RESULT=' if bpflsm else (b'XHELIX_VM_EGRESSGUARD_RESULT=' if egressguard else
                  (b'XHELIX_VM_FUNCTIONAL_RESULT=' if functional else b'XHELIX_VM_PREFLIGHT_RESULT=')))))
        verdict = 'PASS' if marker+b'PASS' in serial else ('FAIL' if marker+b'FAIL' in serial else 'NO_GUEST_VERDICT')
        metadata['guest_verdict'] = verdict
        artifact_bytes = sum(p.lstat().st_size for p in work.rglob('*') if p.is_file() and not p.is_symlink())
        metadata['artifact_bytes'] = artifact_bytes
        if artifact_bytes > ARTIFACT_LIMIT:
            raise RuntimeError('artifact limit exceeded')
        print(f'QEMU_EXIT={process.returncode} GUEST_VERDICT={verdict} SERIAL_BYTES={count}', flush=True)
        return 0 if process.returncode == 0 and verdict == 'PASS' and reason is None else 1
    except BaseException as exc:
        metadata['runner_error'] = str(exc)
        raise
    finally:
        if process is not None:
            stop_owned(process)
            metadata['qemu_exit'] = process.returncode
        os.close(kernel_fd); os.close(image_fd)
        metadata['elapsed_seconds'] = round(time.monotonic() - start, 3)
        (work / 'result.json').write_text(json.dumps(metadata, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--functional', action='store_true', help='run explicitly built guest-only functional fixture')
    parser.add_argument('--egressguard', action='store_true', help='exercise packaged egressguard ELF inside disposable guest')
    parser.add_argument('--bpflsm', action='store_true', help='exercise actual BPF-LSM exec/socket denial and link rollback in disposable guest')
    parser.add_argument('--bpflsm-disabled', action='store_true', help='qualify explicit unavailable reporting with BPF-LSM omitted from the disposable guest LSM chain')
    parser.add_argument('--replyproto', action='store_true', help='caged-server reply regression under the production egressguard cage')
    parser.add_argument('--lineage', action='store_true', help='Phase L0 lineage regression: production sensor ELF, fork/exec/accept attribution')
    parser.add_argument('--dnscapture', action='store_true', help='Phase L2.5 DNS capture regression: production sensor ELF, PID-attributed DNS answers, spoof rejection')
    parser.add_argument('--loadprof', action='store_true', help='overload profiler: real daemon + eBPF + vps1-shaped load, CPU profile over serial')
    parser.add_argument('--cageslice', action='store_true', help='workload-cage proof: policy on an empty parent cgroup cages later children (design P6 V1/V2/V5)')
    parser.add_argument('--cagesystemd', action='store_true', help='workload-cage proof under a real systemd PID 1 (design P6 V3)')
    parser.add_argument('--scope', action='store_true', help='scoped collection proof: only processes in a registered cage slice produce events (plan M1/P1)')
    parser.add_argument('--kernel', default='/boot/vmlinuz-6.8.0-147-generic')
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    try:
        return run(Path(args.kernel), args.functional, args.egressguard, args.bpflsm, args.bpflsm_disabled, args.replyproto, args.lineage, args.dnscapture, args.loadprof, args.cageslice, args.cagesystemd, args.scope)
    except (Exception, KeyboardInterrupt) as exc:
        print(f'PREFLIGHT_RUNNER_FAILED: {exc}', file=sys.stderr, flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
