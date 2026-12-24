#!/usr/bin/env bash
# Disposable host only. Kills the daemon and one machine's Firecracker at the same moment, then
# reports whether the next daemon's startup barrier opened the host.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'disposable runner only' >&2; exit 2; }
ROUNDS=${ROUNDS:-12}
ALPINE=alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
daemon_pid() { systemctl show -p MainPID --value briqyardd; }
fc_pid() {
  pgrep -a firecracker | awk -v want="${1//_/-}" '{ for (i = 1; i < NF; i++) if ($i == "--id" && $(i+1) == want) { print $1; exit } }'
}
run() { briqyard machine run --sleep never --namespace barrier --image "$ALPINE" --memory 4096 --vcpus 2 --name "$1" -- sleep 86400 | jq -r .id; }
next_daemon() {
  local old=$1 i pid
  for i in $(seq 1 600); do
    pid=$(daemon_pid)
    if [ "$pid" != 0 ] && [ "$pid" != "$old" ] && briqyard status >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  echo 'no replacement daemon' >&2
  return 1
}
closed=0
for round in $(seq 1 "$ROUNDS"); do
  id=$(run "lost-$round")
  briqyard machine wait --for running "$id" >/dev/null
  briqyard machine exec "$id" -- sh -c 'dd if=/dev/urandom of=/dev/shm/fill bs=1M count=1500 2>/dev/null'
  vmm=$(fc_pid "$id")
  old=$(daemon_pid)
  systemctl reset-failed briqyardd
  kill -9 "$old" "$vmm"
  next_daemon "$old"
  line=$(journalctl --output cat "_PID=$(daemon_pid)" | grep -m1 'recovery barrier unresolved' || true)
  if [ -n "$line" ]; then
    closed=$((closed+1))
    echo "round $round: CLOSED: ${line:0:400}"
    if briqyard machine ls --namespace barrier >/dev/null 2>&1; then echo "round $round: machine list answers"; else echo "round $round: machine list refused"; fi
    old=$(daemon_pid)
    systemctl reset-failed briqyardd
    kill -9 "$old"
    next_daemon "$old"
  else
    echo "round $round: open"
  fi
  briqyard machine rm "$id" >/dev/null
done
echo "barrier closed in $closed of $ROUNDS rounds"
