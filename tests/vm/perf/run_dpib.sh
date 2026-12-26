# Runs ON the perf VM: DPI reader comparison (review finding 12). Four variants x 3 reps, order rotated per rep.
#   baseline  no daemon
#   old       daemon built from 10feb24 (unfiltered AF_PACKET reader), unscoped
#   new       daemon with the kernel-filtered reader, unscoped
#   nodpi     the new daemon with sensors.dpi.enabled=false (/etc/xhelix/xhelix-nodpi.yaml), unscoped
# usage: nohup bash run_dpib.sh OUTDIR > OUTDIR.log 2>&1 &
OUT=${1:-/var/tmp/dpib}
export PERF_S1_SECS=${PERF_S1_SECS:-5} PERF_SETTLE=${PERF_SETTLE:-20}
mkdir -p $OUT
cellrun() { # variant rep
  v=$1; r=$2; unset PERF_EXE PERF_CFG; mode=unscoped
  case $v in
    baseline) mode=baseline ;;
    old) export PERF_EXE=/usr/local/bin/xhelix_old ;;
    new) export PERF_EXE=/usr/local/bin/xhelix_new ;;
    nodpi) export PERF_EXE=/usr/local/bin/xhelix_new PERF_CFG=/etc/xhelix/xhelix-nodpi.yaml ;;
  esac
  echo "=== rep $r variant $v $(date +%T)"
  python3 /opt/perf/perf.py cell $mode $r $OUT/$v || echo "CELL FAILED $v $r"
  if [ $v != baseline ]; then
    echo "exe: $(sudo readlink /proc/$(systemctl show -p MainPID --value xhelix)/exe)"
    sudo journalctl -u xhelix --since "-10 min" --no-pager | grep -i "dpi" | tail -2
  fi
}
for ord in "baseline old new nodpi" "old new nodpi baseline" "new nodpi baseline old"; do
  rep=$((${rep:-0}+1))
  for v in $ord; do cellrun $v $rep; done
done
echo ALLDONE
