#!/bin/zsh
# L187 on 7a12204 and the exploitation patch, at 1-minute load < 10, yielding to verifier timing.
PY=/Users/lavinialencar/Developer/dark-factory/kit/.venv/bin/python
D=/tmp/opt-svc-BdrM
cd /Users/lavinialencar/Developer/dark-factory/band-work/exposure-practice
gate() {
  while true; do
    l=$(sysctl -n vm.loadavg | awk '{print $2}')
    if [ -d /Users/lavinialencar/Developer/dark-factory/band-work/exposure-checks/.lock ] || pgrep -f "[t]est_perf" >/dev/null; then echo "$(date +%T) lock held or verifier timing running, waiting"; sleep 30; continue; fi
    if (( l < 10 )); then echo "$(date +%T) load $l, go"; return; fi
    sleep 30
  done
}
for p in standard shared staggered interrupted; do
  gate
  env -u PYTHONHASHSEED $PY sim/world_run.py --stage=4 --service $D/svc_7a12204/stage-4/service --policies start,default --seeds 0-5 --profile $p --port 9400 --out sim/s4/http_7a12204_$p.json > sim/s4/http_7a12204_$p.txt 2>&1
  echo "$(date +%T) $p base done, load $(sysctl -n vm.loadavg)"
done
for p in standard shared staggered interrupted; do
  for v in svc_7a12204/stage-4/service; do
    gate
    env -u PYTHONHASHSEED $PY sim/s4/fullvol.py $D/$v $p 0 9420 2>&1 | tail -1 | sed "s|^|$v |"
  done
done
echo ALLDONE
