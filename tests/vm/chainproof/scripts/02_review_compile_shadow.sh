set -e
# Real owner review of the learned behaviour (accept SAFE+NEUTRAL, REJECT the
# 8.8.8.8:443 item), signed finalize, compile, start the real 168-window shadow.
# Run when `xhelixctl behavior units` shows the unit ready.
KEY=/etc/xhelix/brp/vmop.key
for W in chaina chainb; do
  U=workload:$W
  SHA=$(sudo xhelixctl behavior dossier $U --json | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["dossier"]["profiles"][0]["readiness"]["sha256"])')
  echo "=== $U sha=$SHA"
  sudo xhelixctl review start $U --sha $SHA >/dev/null
  sudo xhelixctl review show $U --sha $SHA | head -30
  if [ $W = chaina ]; then
    REJ=$(sudo xhelixctl review show $U --sha $SHA --json | python3 -c '
import sys,json
d=json.load(sys.stdin)
items=d.get("items") or d.get("Items") or []
for i in items:
    k=i.get("key") or i.get("Key") or ""
    if "8.8.8.8" in k: print(i.get("id") or i.get("ID")); break')
    echo "rejecting item $REJ (8.8.8.8:443)"
    sudo xhelixctl review reject $U $REJ --sha $SHA >/dev/null
  fi
  sudo xhelixctl review accept $U --safe --all-neutral --sha $SHA | tail -3
  sudo xhelixctl review check $U --sha $SHA | tail -5 || true
  sudo xhelixctl review finalize $U --sha $SHA --key $KEY --signer vmop --yes | tail -4
  sudo xhelixctl policy compile $U --sha $SHA | tail -4
  sudo xhelixctl shadow start $U v1 --sha $SHA | tail -3
done
