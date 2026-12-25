# Runs ON the perf VM: S1-S3 matrix, 3 repetitions, configuration order rotated per repetition
# (so drift over the hour does not systematically favour one configuration).
# usage: nohup bash run_all.sh OUTDIR > OUTDIR.log 2>&1 &
OUT=${1:-/var/tmp/perf-results}
mkdir -p $OUT
ORD1="baseline observe enforce observe_rel"
ORD2="observe enforce observe_rel baseline"
ORD3="enforce observe_rel baseline observe"
rep=1
for ord in "$ORD1" "$ORD2" "$ORD3"; do
  for m in $ord; do
    echo "=== rep $rep mode $m $(date +%T)"
    python3 /opt/perf/perf.py cell $m $rep $OUT || echo "CELL FAILED $m $rep"
  done
  rep=$((rep+1))
done
echo ALLDONE
