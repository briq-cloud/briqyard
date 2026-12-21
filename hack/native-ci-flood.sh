#!/usr/bin/env bash
# Exec latency under a guest disk flood for each `block_queues` setting, and suspend -> wake ->
# suspend on the same settings (ADR 0183). Run after hack/native-ci.sh: a disposable GitHub-hosted
# runner with the daemon on 127.0.0.1:7420 and internet for the guest (`apk add fio`).
#
#   hack/native-ci-flood.sh
#
#   NATIVE_FLOOD_QUEUES   the settings to measure, `off` for none (default "off 1 2 4")
#   NATIVE_FLOOD_ROUNDS   every setting once per round, the order rotated (default 3)
#   NATIVE_FLOOD_EXECS    execs of `true` per cell (default 150)
#   NATIVE_FLOOD_SECONDS  length of the flood (default 90)
set -uo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
QUEUES=(${NATIVE_FLOOD_QUEUES:-off 1 2 4})
ROUNDS=${NATIVE_FLOOD_ROUNDS:-3}
EXECS=${NATIVE_FLOOD_EXECS:-150}
SECONDS_FLOOD=${NATIVE_FLOOD_SECONDS:-90}
VCPUS=4
NS=flood-ci
HARNESS=$(cd "$(dirname "$0")" && pwd)
OUT=${NATIVE_FLOOD_OUT:-native-logs/flood.tsv}
mkdir -p "$(dirname "$OUT")"
: > "$OUT"
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
. "$HARNESS/suite-end.sh"
die() { echo "SETUP FAILED: $*" >&2; exit 1; }
M=
cleanup() {
  local rc=$?
  set +e
  [ -z "$M" ] || briqyard machine rm "$M" >/dev/null 2>&1
  suite_early_end "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

ready() { for _ in $(seq 1 90); do briqyard status >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
# The setting is read at the daemon's start: a restart suspends the machines, none is running here.
set_queues() {
  sudo python3 - "$1" <<'PY' || die "configuration"
import sys, yaml
from pathlib import Path
p = Path('/etc/briqyard/config.yaml')
c = yaml.safe_load(p.read_text())
if sys.argv[1] == 'off':
    c.pop('block_queues', None)
else:
    c['block_queues'] = int(sys.argv[1])
p.write_text(yaml.safe_dump(c, sort_keys=False).replace('  host_ports:\n  - 9443\n', '  host_ports: [9443]\n'))
PY
  sudo systemctl restart briqyardd || die "restart"
  ready || die "the daemon did not come back"
}
new_machine() {
  M=$(briqyard machine run --image alpine:3.20 --name "flood-$1" --namespace $NS --memory 2048 --vcpus $VCPUS --volume 8G:/data --sleep never -- sleep 86400 | jq -r .id) || die "machine"
  briqyard machine wait --for running "$M" >/dev/null || die "machine did not run"
  briqyard machine exec "$M" -- sh -c 'command -v fio >/dev/null || apk add --no-cache fio >/dev/null 2>&1' || die "fio"
}
drop_machine() { briqyard machine rm "$M" >/dev/null 2>&1; M=; }
data_queues() {
  briqyard machine exec "$M" -- sh -c 'd=$(basename "$(findmnt -no SOURCE /data)"); ls /sys/block/$d/mq | wc -l'
}
pct() { sort -n | awk -v p="$1" '{a[NR]=$1} END {if (NR) {i=int(NR*p/100); if (i<1) i=1; print a[i]}}'; }

flood_cell() {
  local q=$1 round=$2 times rc s e ok=0 bad=0
  set_queues "$q"
  new_machine "$q"
  local seen; seen=$(data_queues)
  briqyard machine exec -i "$M" -- sh -c 'cat > /tmp/flood.fio' <<JOB
[global]
directory=/data
direct=1
ioengine=libaio
time_based
runtime=$SECONDS_FLOOD
group_reporting
[rr]
rw=randrw
bs=4k
iodepth=64
numjobs=4
size=1g
[sw]
rw=write
bs=1M
iodepth=32
size=2g
JOB
  briqyard machine exec "$M" -- sh -c 'nohup fio --output-format=json --output=/tmp/fio.json /tmp/flood.fio >/dev/null 2>&1 &' || die "fio start"
  sleep 5
  times=$(mktemp)
  for _ in $(seq 1 "$EXECS"); do
    s=$(date +%s.%N)
    timeout 60 briqyard machine exec "$M" -- true >/dev/null 2>&1; rc=$?
    e=$(date +%s.%N)
    if [ $rc = 0 ]; then ok=$((ok+1)); else bad=$((bad+1)); fi
    echo "$(echo "$e - $s" | bc -l)" >> "$times"
  done
  # What the flood did, once it ends.
  for _ in $(seq 1 $((SECONDS_FLOOD + 60))); do briqyard machine exec "$M" -- sh -c 'pgrep fio >/dev/null' >/dev/null 2>&1 || break; sleep 1; done
  local fio; fio=$(briqyard machine exec "$M" -- cat /tmp/fio.json 2>/dev/null)
  local iops mbps
  iops=$(echo "$fio" | jq -r '[.jobs[] | select(.jobname == "rr") | .read.iops + .write.iops] | add // 0 | floor' 2>/dev/null || echo 0)
  mbps=$(echo "$fio" | jq -r '[.jobs[] | select(.jobname == "sw") | .write.bw] | add // 0 | . / 1024 | floor' 2>/dev/null || echo 0)
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$q" "$round" "$seen" "$ok" "$bad" "$(pct 50 < "$times")" "$(pct 95 < "$times")" "$(sort -n "$times" | tail -1)" "$iops/$mbps" | tee -a "$OUT"
  rm -f "$times"
  drop_machine
}

echo "== exec latency under a flood (cell: queues, round, queues the guest sees, execs ok, failed, p50 s, p95 s, max s, flood 4k IOPS/seq MB/s)"
for round in $(seq 1 "$ROUNDS"); do
  n=${#QUEUES[@]}
  for i in $(seq 0 $((n - 1))); do
    flood_cell "${QUEUES[$(( (i + round - 1) % n ))]}" "$round"
  done
done

echo "== suspend -> wake -> suspend -> wake"
for q in "${QUEUES[@]}"; do
  set_queues "$q"
  new_machine "sus-$q"
  briqyard machine exec "$M" -- sh -c 'echo first > /dev/shm/mark; dd if=/dev/urandom of=/data/blob bs=1M count=64 2>/dev/null; sync; sha256sum /data/blob > /data/sum' || die "marks"
  briqyard machine stop --suspend "$M" >/dev/null || die "first suspend"
  briqyard machine start "$M" >/dev/null || die "first wake"
  briqyard machine wait --for running "$M" >/dev/null
  check "queues=$q: the first wake resumes the memory" '[ "$(briqyard machine exec "$M" -- cat /dev/shm/mark)" = first ]'
  briqyard machine exec "$M" -- sh -c 'echo second >> /dev/shm/mark; dd if=/dev/urandom of=/data/blob2 bs=1M count=32 2>/dev/null; sync; sha256sum /data/blob2 > /data/sum2' || die "second marks"
  briqyard machine stop --suspend "$M" >/dev/null || die "second suspend, from a restored machine"
  briqyard machine start "$M" >/dev/null || die "second wake"
  briqyard machine wait --for running "$M" >/dev/null
  check "queues=$q: the second wake, from a restored machine's snapshot, resumes the memory" '[ "$(briqyard machine exec "$M" -- cat /dev/shm/mark | paste -sd, -)" = first,second ]'
  check "queues=$q: both memory resumes are events, no cold boot" '[ "$(briqyard events --machine "$M" | awk "\$4 == \"resumed\"" | wc -l)" = 2 ]'
  check "queues=$q: the disk is whole after two cycles" 'briqyard machine exec "$M" -- sh -c "cd /data && sha256sum -c sum sum2" >/dev/null'
  check "queues=$q: the guest sees the configured queues" '[ "$(data_queues)" = "$([ "$q" = off ] && echo 1 || echo $(( q < VCPUS ? q : VCPUS )))" ]'
  check "queues=$q: an exec answers after the cycles" '[ "$(briqyard machine exec "$M" -- echo up)" = up ]'
  drop_machine
done
suite_summary
