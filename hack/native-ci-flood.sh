#!/usr/bin/env bash
# Exec latency under a guest disk flood for each `block_queues` setting, and suspend -> wake ->
# suspend on the same settings (docs/DEVELOPMENT.md, `native firecracker`).
# Run after hack/native-ci.sh: a disposable GitHub-hosted
# runner with the daemon on 127.0.0.1:7420 and internet for the guest (`apk add fio findmnt`).
#
#   hack/native-ci-flood.sh
#
#   NATIVE_FLOOD_QUEUES   the settings to measure, `off` for none (default "off 1 2 4")
#   NATIVE_FLOOD_ROUNDS   every setting once per round, the order rotated (default 3)
#   NATIVE_FLOOD_EXECS    execs of `true` per cell (default 2000, a window of tens of seconds)
#   NATIVE_FLOOD_SECONDS  the flood's longest length; it ends with the last exec (default 300)
#
# A cell is valid when the guest sees the expected queues and both fio jobs ran without error for
# the whole of the exec window. Latency and failed execs are reported, never asserted: they are
# what is measured. A row ends with `valid` or `INVALID`. The daemon must know `block_queues` for
# a number setting (a build of a ref that has it): the run stops before the first cell otherwise.
# What the guest sees cannot tell `off` from 1, so the configuration is read back as well.
set -uo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
QUEUES=(${NATIVE_FLOOD_QUEUES:-off 1 2 4})
ROUNDS=${NATIVE_FLOOD_ROUNDS:-3}
EXECS=${NATIVE_FLOOD_EXECS:-2000}
SECONDS_FLOOD=${NATIVE_FLOOD_SECONDS:-300}
VCPUS=4
[ "${#QUEUES[@]}" -gt 0 ] || { echo 'NATIVE_FLOOD_QUEUES names no setting' >&2; exit 2; }
for q in "${QUEUES[@]}"; do [[ $q = off || $q =~ ^[1-9][0-9]*$ ]] || { echo "NATIVE_FLOOD_QUEUES: $q is not off or a number" >&2; exit 2; }; done
[[ $ROUNDS =~ ^[1-9][0-9]*$ && $EXECS =~ ^[1-9][0-9]*$ && $SECONDS_FLOOD =~ ^[1-9][0-9]*$ ]] || { echo 'rounds, execs and seconds are positive integers' >&2; exit 2; }
NS=flood-ci
HARNESS=$(cd "$(dirname "$0")" && pwd)
OUT=${NATIVE_FLOOD_OUT:-native-logs/flood.tsv}
FIO_DIR=$(dirname "$OUT")/fio
mkdir -p "$FIO_DIR" || { echo "cannot create $FIO_DIR" >&2; exit 2; }
CELLS=0
: > "$OUT" || { echo "cannot write $OUT" >&2; exit 2; }
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
. "$HARNESS/suite-end.sh"
die() { echo "SETUP FAILED: $*" >&2; exit 1; }
M=
LIVE=/etc/briqyard/config.yaml
ORIG=
SAMPLES=()
cleanup() {
  local rc=$?
  trap '' INT TERM HUP
  set +e
  [ -z "$M" ] || briqyard machine rm "$M" >/dev/null 2>&1
  sudo rm -f "$LIVE.flood"
  rm -f "${SAMPLES[@]}"
  if [ -n "$ORIG" ] && ! sudo cmp -s "$ORIG" "$LIVE"; then
    if sudo cp "$ORIG" "$LIVE" && sudo systemctl restart briqyardd; then
      rm -f "$ORIG"
    else
      echo "the original configuration could not be restored; it is kept in $ORIG" >&2
      [ "$rc" != 0 ] || rc=1
    fi
  else
    [ -z "$ORIG" ] || rm -f "$ORIG"
  fi
  suite_early_end "$rc"
  [ "$rc" = 0 ] || exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

ORIG_TMP=$(mktemp) || die "no temporary file"
sudo cp "$LIVE" "$ORIG_TMP" && [ -s "$ORIG_TMP" ] || { rm -f "$ORIG_TMP"; die "the configuration cannot be read"; }
ORIG=$ORIG_TMP
ready() { for _ in $(seq 1 90); do briqyard status >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
# The candidate configuration for a setting, validated by this daemon before it replaces the live one.
candidate_for() {
  local candidate=$LIVE.flood
  sudo cp "$ORIG" "$candidate" || return 1
  sudo python3 - "$1" "$candidate" <<'PY' || return 1
import sys, yaml
from pathlib import Path
p = Path(sys.argv[2])
c = yaml.safe_load(p.read_text())
if sys.argv[1] == 'off':
    c.pop('block_queues', None)
else:
    c['block_queues'] = int(sys.argv[1])
p.write_text(yaml.safe_dump(c, sort_keys=False).replace('  host_ports:\n  - 9443\n', '  host_ports: [9443]\n'))
PY
  sudo briqyardd --config "$candidate" tls-fingerprint >/dev/null
}
# The setting is read at the daemon's start: a restart suspends the machines, none is running here.
set_queues() {
  candidate_for "$1" || die "this daemon refuses block_queues=$1: build a ref that has the setting"
  sudo mv "$LIVE.flood" "$LIVE" || die "the configuration was not replaced"
  sudo systemctl restart briqyardd || die "restart"
  ready || die "the daemon did not come back"
  local set; set=$(sudo python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1])).get("block_queues", "off"))' "$LIVE") || die "configuration read back"
  [ "$set" = "$1" ] || die "the configuration says block_queues=$set, not $1"
}
new_machine() {
  M=$(briqyard machine run --image alpine:3.20 --name "flood-$1" --namespace $NS --memory 2048 --vcpus $VCPUS --volume 8G:/data --sleep never -- sleep 86400 | jq -r .id) || die "machine"
  briqyard machine wait --for running "$M" >/dev/null || die "machine did not run"
  briqyard machine exec "$M" -- sh -c 'command -v fio >/dev/null && command -v findmnt >/dev/null || apk add --no-cache fio findmnt >/dev/null 2>&1; command -v fio >/dev/null && command -v findmnt >/dev/null' || die "fio and findmnt"
}
drop_machine() { briqyard machine rm "$M" >/dev/null 2>&1 && M=; [ -z "$M" ] || die "machine $M was not removed"; }
data_queues() {
  briqyard machine exec "$M" -- sh -c 'd=$(basename "$(findmnt -no SOURCE /data)"); ls /sys/block/$d/mq | wc -l'
}
pct() { sort -n | awk -v p="$1" '{a[NR]=$1} END {if (NR) {i=int((NR*p+99)/100); if (i<1) i=1; printf "%.3f\n", a[i]}}'; }
expected_queues() { if [ "$1" = off ]; then echo 1; else echo $(( $1 < VCPUS ? $1 : VCPUS )); fi; }

flood_cell() {
  local q=$1 round=$2 ok=0 bad=0 rc s e okt allt seen alive flooding
  set_queues "$q"
  new_machine "$q"
  seen=$(data_queues)
  briqyard machine exec -i "$M" -- sh -c 'cat > /tmp/flood.fio' <<JOB || die "fio job"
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
new_group
rw=write
bs=1M
iodepth=32
size=2g
JOB
  # The files fio reads and writes are laid out first: fio does that before its timed run, and a
  # layout still going on during the execs would be measured as the flood.
  briqyard machine exec "$M" -- sh -c 'fio --create_only=1 /tmp/flood.fio >/dev/null 2>&1 && sync && for i in 0 1 2 3; do [ "$(stat -c %s /data/rr.$i.0)" = 1073741824 ] || exit 1; done && [ "$(stat -c %s /data/sw.0.0)" = 2147483648 ]' || die "fio layout"
  briqyard machine exec "$M" -- sh -c 'nohup fio --output-format=json --output=/tmp/fio.json /tmp/flood.fio >/dev/null 2>&1 &' || die "fio start"
  sleep 5
  # The flood is on before the first exec: fio's own IO shows in the disk's counters.
  flooding=no
  for _ in $(seq 1 30); do
    briqyard machine exec "$M" -- sh -c 'd=$(basename "$(findmnt -no SOURCE /data)"); awk "{print \$9}" /sys/block/$d/stat' 2>/dev/null | grep -qE '^[1-9][0-9]*$' && { flooding=yes; break; }
    sleep 1
  done
  okt=$(mktemp) && allt=$(mktemp) || die "no temporary file for the samples"; SAMPLES+=("$okt" "$allt")
  local w0 w1 window_ms jobs_ok failed_before=$fail
  w0=$(date +%s.%N)
  for _ in $(seq 1 "$EXECS"); do
    s=$(date +%s.%N)
    timeout 60 briqyard machine exec "$M" -- true >/dev/null 2>&1; rc=$?
    e=$(date +%s.%N)
    echo "$e - $s" | bc -l >> "$allt" || die "cannot record a sample"
    if [ $rc = 0 ]; then ok=$((ok+1)); echo "$e - $s" | bc -l >> "$okt" || die "cannot record a sample"; else bad=$((bad+1)); fi
  done
  w1=$(date +%s.%N)
  [ "$(wc -l < "$allt")" = "$EXECS" ] && [ "$(wc -l < "$okt")" = "$ok" ] || die "the samples of the cell are incomplete"
  window_ms=$(echo "($w1 - $w0) * 1000 / 1" | bc -l | cut -d. -f1)
  alive=$(briqyard machine exec "$M" -- sh -c 'pgrep -x fio >/dev/null && echo yes || echo no' 2>/dev/null)
  # An interrupted fio ends its jobs and writes the figures of the time it ran.
  briqyard machine exec "$M" -- sh -c 'pkill -INT -x fio' >/dev/null 2>&1
  for _ in $(seq 1 60); do briqyard machine exec "$M" -- sh -c 'pgrep -x fio >/dev/null' >/dev/null 2>&1 || break; sleep 1; done
  local fio iops mbps
  # A fio ended by a signal prints its notice into the output file before the JSON.
  fio=$(briqyard machine exec "$M" -- cat /tmp/fio.json 2>/dev/null | sed -n '/^{/,$p')
  CELLS=$((CELLS+1))
  echo "$fio" > "$FIO_DIR/$CELLS-$q-$round.json" || die "cannot write the fio output"
  iops=$(echo "$fio" | jq -r '[.jobs[] | select(.jobname == "rr") | .read.iops + .write.iops] | add // 0 | floor' 2>/dev/null || echo 0)
  mbps=$(echo "$fio" | jq -r '[.jobs[] | select(.jobname == "sw") | .write.bw] | add // 0 | . / 1024 | floor' 2>/dev/null || echo 0)
  jobs_ok=$(echo "$fio" | jq -r --argjson w "${window_ms:-0}" '[.jobs[] | select(.jobname == "rr" or .jobname == "sw")] | if length == 2 and all(.[]; .error == 0 and ([.read.runtime, .write.runtime] | max) >= $w * 0.9 and (.read.io_bytes + .write.io_bytes) > 0) then "yes" else "no" end' 2>/dev/null || echo no)
  check "queues=$q round $round: the guest sees $(expected_queues "$q") queue(s) on the flooded disk" '[ "$seen" = "$(expected_queues "$q")" ]'
  check "queues=$q round $round: requests were in flight on the disk before the first exec, and fio ran until the last" '[ "$flooding" = yes ] && [ "$alive" = yes ]'
  check "queues=$q round $round: both fio jobs ran without error for the whole exec window of ${window_ms:-0} ms (4k ${iops:-0} IOPS, sequential ${mbps:-0} MiB/s)" '[ "$jobs_ok" = yes ] && [ "${iops:-0}" -gt 0 ] && [ "${mbps:-0}" -gt 0 ]'
  row=$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$q" "$round" "$seen" "$ok" "$bad" "$(pct 50 < "$okt")" "$(pct 95 < "$okt")" "$(sort -n "$allt" | tail -1 | xargs printf '%.3f')" "$iops" "$mbps" "$([ "$fail" = "$failed_before" ] && echo valid || echo INVALID)" )
  { echo "$row" >> "$OUT" && echo "$row"; } || die "cannot write $OUT"
  rm -f "$okt" "$allt"
  drop_machine
}

for q in "${QUEUES[@]}"; do
  candidate_for "$q" || die "this daemon refuses block_queues=$q: build a ref that has the setting, or measure \`off\` only"
  sudo rm -f "$LIVE.flood"
done

echo "== exec latency under a flood (cell: queues, round, queues seen, execs ok, execs failed, p50 s and p95 s of the ok ones, slowest of all s, flood 4k IOPS, flood sequential MiB/s, valid)"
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
