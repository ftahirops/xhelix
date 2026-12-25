# Runs ON the perf VM after run_all.sh: kernel-probe-only configuration (unscoped) S1-S3 x3, then S1 WARM idle x3 per config.
OUT=${1:-/var/tmp/perf-results}
for rep in 1 2 3; do
  echo "=== unscoped cell r$rep $(date +%T)"; python3 /opt/perf/perf.py cell unscoped $rep $OUT || echo "CELL FAILED unscoped $rep"
done
for rep in 1 2 3; do
  for m in observe enforce unscoped; do
    echo "=== idle warm $m r$rep $(date +%T)"; python3 /opt/perf/perf.py idle $m 120 $rep $OUT || echo "IDLE FAILED $m $rep"
  done
done
echo ALLDONE
