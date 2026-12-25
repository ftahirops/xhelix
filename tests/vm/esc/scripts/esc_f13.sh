set -e
sudo systemctl start xhelix 2>/dev/null; sleep 8
python3 - <<'EOF' > /tmp/f13.args
def fnv(s):
    h=0xcbf29ce484222325
    for c in s.encode():
        h^=c; h=(h*0x100000001b3)&0xffffffffffffffff
    return h
def hexb(b): return ' '.join('%02x'%x for x in b)
import struct
def val(idx,path):
    p=path.encode()
    return struct.pack('<II',idx,len(p))+p.ljust(96,b'\0')
A='/xhelix.slice/xhelix-evilcol.slice'   # the cgroup the attacker creates
B='/xhelix.slice/xhelix-ctrlok.slice'    # control: genuinely registered
# collision simulation: key = FNV(A) but the registered path stored there is NOT A
print('KEYA', hexb(struct.pack('<Q',fnv(A))))
print('VALA', hexb(val(1,'/xhelix.slice/xhelix-someother.slice')))
print('KEYB', hexb(struct.pack('<Q',fnv(B))))
print('VALB', hexb(val(1,B)))
EOF
. /tmp/f13.args 2>/dev/null || true
KEYA=$(grep KEYA /tmp/f13.args | cut -d' ' -f2-); VALA=$(grep VALA /tmp/f13.args | cut -d' ' -f2-)
KEYB=$(grep KEYB /tmp/f13.args | cut -d' ' -f2-); VALB=$(grep VALB /tmp/f13.args | cut -d' ' -f2-)
count() { sudo bpftool map dump name xh_scope_stats -j | python3 -c "
import json,sys
d=json.load(sys.stdin)
for e in d:
    if e['formatted']['key']==2: print(sum(v['value'] for v in e['formatted']['values']))"; }
echo "mkdir-registered counter before: $(count)"
sudo bpftool map update name xh_scope_names key hex $KEYA value hex $VALA
sudo bpftool map update name xh_scope_names key hex $KEYB value hex $VALB
sudo mkdir /sys/fs/cgroup/xhelix.slice/xhelix-evilcol.slice
echo "after mkdir of the colliding (hash-equal, path-different) cgroup: $(count)  (must be unchanged)"
sudo mkdir /sys/fs/cgroup/xhelix.slice/xhelix-ctrlok.slice
echo "after mkdir of the genuinely registered control: $(count)  (must be +1)"
sudo rmdir /sys/fs/cgroup/xhelix.slice/xhelix-evilcol.slice /sys/fs/cgroup/xhelix.slice/xhelix-ctrlok.slice
sudo bpftool map delete name xh_scope_names key hex $KEYA 2>/dev/null || true
sudo bpftool map delete name xh_scope_names key hex $KEYB 2>/dev/null || true
