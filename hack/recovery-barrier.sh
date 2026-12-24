#!/usr/bin/env bash
# Disposable host only. Kills the daemon, then one machine's Firecracker a little later, so that
# the VMM is still exiting when the next daemon reaches its startup barrier. Reports whether the
# barrier opened the host, and in how many rounds it had to wait.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'disposable runner only' >&2; exit 2; }
ROUNDS=${ROUNDS:-12}
LARGE_ROUNDS=${LARGE_ROUNDS:-6}
ALPINE=alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
daemon_pid() { systemctl show -p MainPID --value briqyardd; }
fc_pid() {
  pgrep -a firecracker | awk -v want="${1//_/-}" '{ for (i = 1; i < NF; i++) if ($i == "--id" && $(i+1) == want) { print $1; exit } }'
}
run() { briqyard machine run --sleep never --namespace barrier --image "$ALPINE" --memory "$2" --vcpus 2 --name "$1" -- sleep 86400 | jq -r .id; }
next_daemon() {
  local old=$1 i pid
  for i in $(seq 1 900); do
    pid=$(daemon_pid)
    if [ "$pid" != 0 ] && [ "$pid" != "$old" ] && briqyard status >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  echo 'no replacement daemon' >&2
  return 1
}
closed=0 waited=0 total=0
# The runner has 16 GiB and the host takes 12 GiB of machines: 10 GiB is the largest tried.
for round in $(seq 1 "$ROUNDS") $(seq -f 'large%g' 1 "$LARGE_ROUNDS"); do
  case $round in
    large*) mem=10240; fill=8000; delay=$(( (${round#large} - 1) * 100 )) ;;
    *) mem=4096; fill=1500; delay=$(( (round - 1) % 16 * 40 )) ;;
  esac
  total=$((total+1))
  id=$(run "lost-$round" "$mem")
  briqyard machine wait --for running "$id" >/dev/null
  briqyard machine exec "$id" -- sh -c "mount -o remount,size=95% /dev/shm; dd if=/dev/urandom of=/dev/shm/fill bs=1M count=$fill 2>/dev/null; du -m /dev/shm/fill"
  vmm=$(fc_pid "$id")
  grep VmRSS "/proc/$vmm/status"
  old=$(daemon_pid)
  systemctl reset-failed briqyardd
  kill -9 "$old"
  sleep "$(printf '0.%03d' "$delay")"
  kill -9 "$vmm"
  next_daemon "$old"
  log=$(journalctl --output cat "_PID=$(daemon_pid)")
  line=$(grep -m1 'recovery barrier unresolved' <<<"$log" || true)
  ms=$(grep -E '"phase":"(leaf inventory|inventory recheck)"' <<<"$log" | sed -E 's/.*"phase":"([^"]*)".*"elapsed_ms":([0-9]+).*/\1=\2/' | tr '\n' ' ' || true)
  grep -qE 'inventory=([4-9][0-9]|[0-9]{3,})|recheck=([4-9][0-9]|[0-9]{3,})' <<<"$ms" && waited=$((waited+1))
  if [ -n "$line" ]; then
    closed=$((closed+1))
    echo "round $round (delay ${delay} ms): CLOSED: $ms${line:0:400}"
    old=$(daemon_pid)
    systemctl reset-failed briqyardd
    kill -9 "$old"
    next_daemon "$old"
  else
    echo "round $round (delay ${delay} ms): open $ms"
  fi
  briqyard machine rm "$id" >/dev/null
done
echo "barrier closed in $closed of $total rounds; it waited in $waited"
