#!/bin/sh
# Build guest fixture and stage the fresh release ELF; this does not load or
# attach BPF on the build host.
set -eu
cd "$(dirname "$0")/../.."
output=/tmp/xhelix-native-vm/build
python3 - <<'PYPRIVATE'
import os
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
test -f dist/bpf/xhelix-egressguard.o || { echo 'run make ebpf first'; exit 2; }
readelf -h dist/bpf/xhelix-egressguard.o | grep -q 'Machine:.*Linux BPF'
CGO_ENABLED=0 go build -trimpath -ldflags '-s -w' -tags xhelix_vm -o "$output/vm-egressguard" ./tests/vm/egressguard
install -m 0444 dist/bpf/xhelix-egressguard.o "$output/xhelix-egressguard.o"
