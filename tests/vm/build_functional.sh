#!/bin/sh
# Compile guest-only artifacts; never starts a daemon, attaches BPF or loads policy.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
python3 - <<'PYPRIVATE'
import os, stat
base='/tmp/xhelix-native-vm'
try: os.mkdir(base,0o700)
except FileExistsError: pass
fd=os.open(base,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
try:
    info=os.fstat(fd)
    if info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise SystemExit('refusing nonprivate/unowned VM scratch')
    try: os.mkdir('build',0o700,dir_fd=fd)
    except FileExistsError: pass
    build=os.open('build',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
    try:
        if os.fstat(build).st_uid!=os.geteuid(): raise SystemExit('unowned VM build directory')
        os.fchmod(build,0o700)
    finally: os.close(build)
finally: os.close(fd)
PYPRIVATE
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-fixture" ./tests/vm/fixture
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-role-app" ./tests/vm/roleapp
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_launch_helper -o "$output/xhelix-launch-helper" ./cmd/xhelix-launch-helper
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -o "$output/xhelix" ./cmd/xhelix
clang-18 -g -O2 -target bpf -D__TARGET_ARCH_x86 -I sensors/ebpf/progs -I /usr/include/x86_64-linux-gnu -c sensors/ebpf/progs/taskprobe.bpf.c -o "$output/xhelix-taskprobe.o"
