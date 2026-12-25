set -u
# After a real activation + arm: damage each stored artifact in place (same
# size, one byte), prove `cage verify` fails closed, then restore it.
B=/var/lib/xhelix/baseline/units/policy
POL=$(sudo find $B/versions -name 'policy-v0001.json' | grep -i chaina | head -1)
[ -n "$POL" ] || POL=$(sudo find $B/versions -name 'policy-v0001.json' | head -1)
LOG=$B/activation/activations.jsonl
REC=/var/lib/xhelix/cage/chaina.json
GATE=$(sudo find $B/activation/gates -name '*.json' | head -1)
flip() { sudo python3 - "$1" "$2" <<'PY'
import sys
p, mode = sys.argv[1], sys.argv[2]
b = bytearray(open(p, 'rb').read())
if mode == 'sig':               # corrupt the operator signature inside the activation record
    i = b.find(b'"signature":"') + len(b'"signature":"') + 3
else:
    i = len(b) // 2
    while not (97 <= b[i] <= 100): i += 1
b[i] += 1
open(p, 'wb').write(b)
PY
}
try() { # name file mode
  echo "=== tamper: $1 ($2)"
  sudo cp -p "$2" /tmp/tamper.bak
  flip "$2" "${3:-byte}"
  sleep 1
  sudo xhelixctl cage verify chaina; echo "  cage verify rc=$?"
  sudo cp -p /tmp/tamper.bak "$2"
  sleep 1
  sudo xhelixctl cage verify chaina; echo "  after restore: cage verify rc=$?"
}
try "policy file" "$POL"
try "gate report" "$GATE"
try "activation log record (signature byte)" "$LOG" sig
try "arm receipt" "$REC"
