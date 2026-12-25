# Runs ON the perf VM (needs setup.sh 100 first): S4 N simultaneous caged workloads, 3 reps, enforce and observe.
OUT=${1:-/var/tmp/perf-results}
for rep in 1 2 3; do
  for n in 10 50 100; do
    for m in enforce observe; do
      echo "=== s4 $m N=$n rep $rep $(date +%T)"
      python3 /opt/perf/perf.py s4 $m $n $OUT/rep$rep || echo "S4 FAILED $m $n $rep"
    done
  done
done
echo ALLDONE
