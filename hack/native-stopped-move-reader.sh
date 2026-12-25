#!/usr/bin/env bash
# Real daemon startup reader proof on the disposable upgrade or two-host runner.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] \
  && [ -n "${RUNNER_TEMP:-}" ] && [ -d "$RUNNER_TEMP" ] \
  || { echo "stopped-move reader fixture requires a disposable hosted runner" >&2; exit 2; }
headers=()
case "${BRIQYARD_NATIVE_STOPPED_MOVE_READER:-}" in
  native-ci-two-hosts) unset BRIQYARD_TOKEN ;;
  native-ci-upgrade)
    [ "${BRIQYARD_TOKEN:-}" = upgrade-ci-token ] || exit 2
    headers=(-H "Authorization: Bearer $BRIQYARD_TOKEN")
    ;;
  *) echo "stopped-move reader fixture requires a disposable native harness" >&2; exit 2 ;;
esac
export BRIQYARD_URL=http://127.0.0.1:7430
unset BRIQYARD_METRICS_TOKEN

HARNESS=$(cd "$(dirname "$0")" && pwd)
. "$HARNESS/suite-end.sh"
T="native-reader-$$-$RANDOM"
WORK=$(mktemp -d "$RUNNER_TEMP/stopped-move-reader.XXXXXX")
chmod 700 "$WORK"
STORE=/var/lib/briqyard/state
POOL=byard
pass=0; fail=0
phase=admission; failed_phase=
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { fail=$((fail+1)); failed_phase=${failed_phase:-$phase}; echo "  FAIL $1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }

M=; PARKED=; ORDINARY=; M_NS="$T-source"; P_NS="$T-parked"; O_NS="$T-ordinary"
SOURCE_RECORD=; PARKED_RECORD=; DAEMON_TOUCHED=; MATCH_PARENT=; MISMATCH_PARENT=
JOURNAL_IDS=; HOLD_IDS=; FLEET_TOUCHED=; OWNED_ROOTS=; PRIVATE_SUBNET=
COMPAT_SOURCE=; COMPAT_NS=; COMPAT_PROBE_NS=; COMPAT_RESTORE=
PRIVATE_MACHINE="m_${T}-private"
PRIVATE_FIXTURE="$HARNESS/native-private-move-receipts.py"
FD_FIXTURE="$HARNESS/native-stopped-move-fds.py"

curl() { command curl --max-time 5 "${headers[@]}" "$@"; }
machine_id() { jq -er '.id | select(type == "string" and test("^m_[a-z0-9_-]{1,62}$"))'; }
api_code() {
  curl -sS -o "$WORK/response.json" -w '%{http_code}' "$1" || return 1
}
direct_briqyard() { BRIQYARD_URL=http://127.0.0.1:7420 briqyard "$@"; }
move_unresolved() {
  local code
  code=$(api_code "$1") || return 1
  [ "$code" = 503 ] && jq -e '.code == "move_unresolved"' "$WORK/response.json" >/dev/null
}
start_is_fenced() {
  local code
  code=$(curl -sS -X POST -o "$WORK/response.json" -w '%{http_code}' "$1") || return 1
  [ "$code" = 503 ] && jq -e '.code == "move_unresolved"' "$WORK/response.json" >/dev/null
}
zfs_exists() { sudo zfs list -H -o name "$1" >/dev/null 2>&1; }
private_parent_absent() {
  local datasets
  datasets=$(sudo zfs list -H -o name -r "$POOL/moves/target") || return 1
  ! grep -Fxq -- "$1" <<<"$datasets"
}
wait_daemon() {
  local ready=0
  for _ in $(seq 1 60); do
    if curl -fsS http://127.0.0.1:7420/v1/status > "$WORK/status.json" 2>/dev/null \
      && jq -e '.stopped_move_reader_v1 == true' "$WORK/status.json" >/dev/null; then
      ready=1
      break
    fi
    sleep 1
  done
  [ "$ready" = 1 ]
}
wait_fleet() {
  local admission=${1:-no}
  for _ in $(seq 1 60); do
    if curl -fsS http://127.0.0.1:7430/v1/hosts 2>/dev/null \
      | jq -e 'length == 1 and .[0].id == "local" and .[0].state == "ready"
          and (.[0].capacity.memory_mb | numbers) > 0' >/dev/null 2>&1; then
      if [ "$admission" = no ] || curl -fsS http://127.0.0.1:7430/v1/status 2>/dev/null \
        | jq -e '.hosts == 1 and .ready == 1 and any(.regions[]?; .largest_slot
            | (.memory_mb | numbers) >= 384 and (.disk_mb | numbers) >= 3072)' >/dev/null 2>&1; then
        return 0
      fi
    fi
    sleep 1
  done
  return 1
}
wait_stopped() {
  local ready=0
  for _ in $(seq 1 60); do
    if briqyard machine get "$1" | jq -e '.state == "stopped"' >/dev/null 2>&1 \
      && sudo jq -e '.state == "stopped" and .pid == 0' "$STORE/machines/$1.json" >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  [ "$ready" = 1 ]
}
start_event_count_is_two() {
  curl -fsS "http://127.0.0.1:7420/v1/events?machine=$M&limit=5000" \
    | jq -e '[.events[] | select(.reason == "started")] | length == 2' >/dev/null
}
wait_restarted() {
  local ready=0
  for _ in $(seq 1 60); do
    if curl -fsS "http://127.0.0.1:7420/v1/machines/$M" \
      | jq -e '.state == "running"' >/dev/null 2>&1 \
      && start_event_count_is_two; then
      ready=1
      break
    fi
    sleep 1
  done
  [ "$ready" = 1 ]
}
source_stays_hidden() {
  curl -fsS http://127.0.0.1:7420/v1/status > "$WORK/status.json" \
    && jq -e '.running == 0 and .stopped_move_reader_v1 == true and .stopped_move_custody == true' "$WORK/status.json" >/dev/null \
    && sudo jq -e '.state == "stopped" and .pid == 0 and .stopped_reason == "host"' "$MACHINE_DIR/$M.json" >/dev/null \
    && start_event_count_is_two
}
no_boot_window() {
  local samples=$((CONTROL_SECONDS + 5))
  for _ in $(seq 1 "$samples"); do
    source_stays_hidden || return 1
    sleep 1
  done
  source_stays_hidden
}
host_start_control() {
  local began=$SECONDS
  wait_restarted || return 1
  CONTROL_SECONDS=$((SECONDS - began))
}
private_bridge_index() {
  local subnet_index
  subnet_index=$(jq -er '.subnet.index | numbers' "$WORK/private-hold.json") || return 1
  ip -j -d link show dev "by$subnet_index" \
    | jq -er 'select(length == 1) | .[0] | select(.linkinfo.info_kind == "bridge") | .ifindex'
}
private_receipts_replay() {
  local bridge
  bridge=$(private_bridge_index) || return 1
  curl -fsS "http://127.0.0.1:7420/v1/namespaces/$O_NS" \
    | jq -e --arg subnet "$PRIVATE_SUBNET" '.subnet == $subnet' >/dev/null || return 1
  python3 "$PRIVATE_FIXTURE" replay "$WORK" \
    && [ "$(private_bridge_index)" = "$bridge" ] \
    && [ "$(BRIQYARD_URL=http://127.0.0.1:7420 briqyard machine exec "$ORDINARY" -- hostname)" = "$T-ordinary" ]
}
cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ -n "$DAEMON_TOUCHED" ]; then
    if [ -n "$M" ] && [ -z "$FLEET_TOUCHED" ]; then
      briqyard machine stop "$M" >/dev/null 2>&1
    fi
    sudo systemctl stop briqyardd >/dev/null 2>&1 || rc=1
    for id in $JOURNAL_IDS; do sudo rm -f "$STORE/stopped-moves/$id.json" || rc=1; done
    for id in $HOLD_IDS; do sudo rm -f "$STORE/stopped-move-address-holds/$id.json" || rc=1; done
    if [ -n "$SOURCE_RECORD" ] && [ -f "$SOURCE_RECORD" ]; then
      sudo mv "$SOURCE_RECORD" "$STORE/machines/$M.json" || rc=1
    fi
    if [ -n "$PARKED_RECORD" ] && [ -f "$PARKED_RECORD" ]; then
      sudo mv "$PARKED_RECORD" "$STORE/machines/$PARKED.json" || rc=1
    fi
    sudo systemctl start briqyardd >/dev/null 2>&1 && wait_daemon >/dev/null 2>&1 || rc=1
  fi
  if [ -n "$COMPAT_RESTORE" ]; then
    compatible_install "$COMPAT_RESTORE" "$HARNESS/bootstrap-host.sh" "$WORK/restore-on-exit.log" || rc=1
  fi
  if [ -n "$FLEET_TOUCHED" ]; then
    sudo systemctl start briqyard-fleet >/dev/null 2>&1 && wait_fleet >/dev/null 2>&1 || rc=1
  fi
  for parent in "$MATCH_PARENT" "$MISMATCH_PARENT"; do
    [ -z "$parent" ] || private_parent_absent "$parent" \
      || sudo zfs destroy -r "$parent" >/dev/null 2>&1 || rc=1
  done
  for parent in $OWNED_ROOTS; do
    sudo zfs destroy "$parent" >/dev/null 2>&1 || rc=1
  done
  for id in "$M" "$PARKED" "$ORDINARY"; do
    [ -z "$id" ] || timeout 60 briqyard machine destroy "$id" >/dev/null 2>&1 || rc=1
  done
  for ns in "$COMPAT_NS" "$COMPAT_PROBE_NS"; do
    [ -n "$ns" ] || continue
    if [ "$ns" = "$COMPAT_NS" ] && [ -n "$COMPAT_SOURCE" ]; then
      BRIQYARD_URL=http://127.0.0.1:7420 timeout 60 briqyard machine destroy "$COMPAT_SOURCE" >/dev/null 2>&1 || rc=1
    fi
    BRIQYARD_URL=http://127.0.0.1:7420 timeout 60 briqyard namespace rm "$ns" >/dev/null 2>&1 || rc=1
  done
  for ns in "$M_NS" "$P_NS" "$O_NS"; do
    for id in $(timeout 10 briqyard machine ls --namespace "$ns" 2>/dev/null | awk 'NR>1 {print $1}'); do
      [[ "$id" =~ ^m_[a-z0-9_-]{1,62}$ ]] || { rc=1; continue; }
      timeout 60 briqyard machine destroy "$id" >/dev/null 2>&1 || rc=1
    done
    timeout 60 briqyard namespace rm "$ns" >/dev/null 2>&1 || rc=1
  done
  rm -rf "$WORK" || rc=1
  if [ "$rc" != 0 ]; then
    echo "::error title=Stopped move native fixture phase::${failed_phase:-$phase}"
  fi
  [ -n "$SUITE_DONE" ] || suite_early_end "$rc"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

echo "== native stopped-move reader"
check "fresh one-host disposable setup" \
  'sudo systemctl is-active --quiet briqyardd && sudo systemctl is-active --quiet briqyard-fleet && sudo zpool list -H -o name "$POOL" | grep -qx "$POOL" && curl -fsS http://127.0.0.1:7420/v1/status | jq -e '\''.machines == 0 and .running == 0 and .stopped_move_reader_v1 == true'\'' >/dev/null'
if [ "$fail" -ne 0 ]; then suite_summary; exit; fi
existing=$(sudo find "$STORE/stopped-moves" "$STORE/stopped-move-address-holds" -maxdepth 1 -name '*.json' -print -quit)
if [ -n "$existing" ]; then
  bad "fresh reader store has no pre-existing custody"
  suite_summary
  exit
fi

check "fleet observes one local host with room for the reader workload" 'wait_fleet yes'
if [ "$fail" -ne 0 ]; then suite_summary; exit; fi

phase=workload-setup
M=$(briqyard machine run --image alpine:3.20 --name "$T-source" --namespace "$M_NS" --memory 128 --volume 1G:/data --sleep never -- sleep 3600 | machine_id)
PARKED=$(briqyard machine run --image alpine:3.20 --name "$T-parked" --namespace "$P_NS" --memory 128 --volume 1G:/data --sleep never -- sleep 3600 | machine_id)
briqyard machine exec "$M" -- sh -c 'printf "root-mark" >/root/mark && printf "data-mark" >/data/mark && sync' >/dev/null
source_guids=$(sudo zfs get -H -o value guid "$POOL/m/$M/root" "$POOL/m/$M/data")
parked_guids=$(sudo zfs get -H -o value guid "$POOL/m/$PARKED/root" "$POOL/m/$PARKED/data")
briqyard machine stop "$M" >/dev/null
briqyard machine stop "$PARKED" >/dev/null
wait_stopped "$M"
wait_stopped "$PARKED"
P_VERSION=$(briqyard machine get "$PARKED" | jq -er '.version | numbers')
HOST_ID=$(curl -fsS http://127.0.0.1:7420/v1/status | jq -er .host_id)
MACHINE_DIR="$STORE/machines"
SOURCE_RECORD="$WORK/$M.machine.json"
PARKED_RECORD="$WORK/$PARKED.machine.json"
sudo cp "$MACHINE_DIR/$M.json" "$SOURCE_RECORD"
phase=positive-restart
DAEMON_TOUCHED=1
sudo systemctl stop briqyardd
sudo jq '.stopped_reason = "host"' "$MACHINE_DIR/$M.json" > "$WORK/$M.host-stopped.json"
sudo install -m 0600 "$WORK/$M.host-stopped.json" "$MACHINE_DIR/$M.json"
sudo systemctl start briqyardd
wait_daemon
CONTROL_SECONDS=0
check "without custody, a host-stopped machine boots at startup" 'host_start_control'
if [ "$fail" -ne 0 ]; then suite_summary; exit; fi
briqyard machine stop "$M" >/dev/null
wait_stopped "$M"
M_VERSION=$(briqyard machine get "$M" | jq -er '.version | numbers')
sudo cp "$MACHINE_DIR/$M.json" "$SOURCE_RECORD"

phase=custody-setup
if [ "$BRIQYARD_NATIVE_STOPPED_MOVE_READER" = native-ci-upgrade ]; then
  curl -fsS http://127.0.0.1:7420/v1/namespaces > "$WORK/namespaces.json"
  PRIVATE_SUBNET=$(python3 "$PRIVATE_FIXTURE" prepare "$WORK" "$T" "$HOST_ID")
  test -n "$PRIVATE_SUBNET"
fi
MATCH_OP="${T}-match"; MISMATCH_OP="${T}-mismatch"
layout=$(sudo zfs list -H -o name -d 2 -r "$POOL")
for parent in "$POOL/moves" "$POOL/moves/target"; do
  if ! grep -Fxq -- "$parent" <<<"$layout"; then
    sudo zfs create -o canmount=off -o mountpoint=none "$parent"
    OWNED_ROOTS="$parent $OWNED_ROOTS"
  fi
done
sudo zfs create -o canmount=off -o mountpoint=none "$POOL/moves/target/$MATCH_OP"
MATCH_PARENT="$POOL/moves/target/$MATCH_OP"
sudo zfs create -o canmount=off -o mountpoint=none "$POOL/moves/target/$MISMATCH_OP"
MISMATCH_PARENT="$POOL/moves/target/$MISMATCH_OP"
sudo zfs create -o canmount=off -o mountpoint=none "$MATCH_PARENT/root"
sudo zfs create -o canmount=off -o mountpoint=none "$MISMATCH_PARENT/root"
MATCH_GUID=$(sudo zfs get -H -o value guid "$MATCH_PARENT")
MISMATCH_ACTUAL_GUID=$(sudo zfs get -H -o value guid "$MISMATCH_PARENT")
MISMATCH_GUID=$(python3 - "$MISMATCH_ACTUAL_GUID" <<'PY'
import sys
print((int(sys.argv[1]) ^ 1) or 2)
PY
)

write_record() {
  local machine=$1 operation=$2 namespace=$3 version=$4 source=$5 target=$6 phase=$7 guid=${8:-}
  local record="$WORK/$machine.json"
  python3 - "$record" "$machine" "$operation" "$namespace" "$version" "$source" "$target" "$phase" "$HOST_ID" "$guid" "${@:9}" <<'PY'
import json
import sys

path, machine, operation, namespace, version, source, target, phase, daemon, guid, *endpoints = sys.argv[1:]
record = {
    "format": "v1",
    "identity": {
        "operation": operation,
        "machine": machine,
        "namespace": namespace,
        "stopped_version": int(version),
        "source": source,
        "target": target,
        "endpoints": endpoints,
    },
    "daemon": daemon,
    "phase": phase,
}
if guid:
    record["cleanup_parent_guid"] = int(guid)
with open(path, "w", encoding="utf-8") as f:
    json.dump(record, f, separators=(",", ":"))
    f.write("\n")
PY
  sudo test ! -e "$STORE/stopped-moves/$machine.json"
  sudo test ! -L "$STORE/stopped-moves/$machine.json"
  JOURNAL_IDS="$JOURNAL_IDS $machine"
  sudo install -m 0600 "$record" "$STORE/stopped-moves/$machine.json"
  sudo sync "$STORE/stopped-moves/$machine.json"
}

fd_fixture() {
  sudo env RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" \
    BRIQYARD_NATIVE_STOPPED_MOVE_READER="$BRIQYARD_NATIVE_STOPPED_MOVE_READER" \
    python3 "$FD_FIXTURE" "$@"
}

prepare_held_listener_restart() {
  local held stale stale_id version stale_path response
  phase=held-listener-workload-ready
  BRIQYARD_URL=http://127.0.0.1:7420 timeout 60 briqyard machine wait --for ready "$ORDINARY" >/dev/null
  phase=held-listener-allocate
  held=$(direct_briqyard endpoint add "$ORDINARY" 8080)
  stale=$(direct_briqyard endpoint add "$ORDINARY" 8081)
  HELD_ID=$(jq -er '.id | select(type == "string" and test("^ep_[a-z0-9_-]{1,61}$"))' <<<"$held")
  stale_id=$(jq -er '.id | select(type == "string" and test("^ep_[a-z0-9_-]{1,61}$"))' <<<"$stale")
  HELD_PORT=$(jq -er '.host_port | numbers' <<<"$held")
  STALE_PORT=$(jq -er '.host_port | numbers' <<<"$stale")
  [ "$HELD_ID" != "$stale_id" ]
  phase=held-listener-old-pid
  OLD_PID=$(sudo systemctl show -p MainPID --value briqyardd)
  [[ "$OLD_PID" =~ ^[1-9][0-9]*$ ]]
  phase=held-listener-initial-fds
  fd_fixture before "$HELD_PORT" "$STALE_PORT" > "$WORK/fd-inodes"
  read -r HELD_INODE STALE_INODE < "$WORK/fd-inodes"
  phase=held-listener-positive-traffic
  response=$(command curl --noproxy '*' -fsS --max-time 5 "http://127.0.0.1:$HELD_PORT/")
  phase=held-listener-positive-body
  [ "$response" = stopped-move-reader ]
  phase=held-listener-stop-machine
  direct_briqyard machine stop "$ORDINARY" >/dev/null
  BRIQYARD_URL=http://127.0.0.1:7420 wait_stopped "$ORDINARY"
  phase=held-listener-install-fence
  version=$(direct_briqyard machine get "$ORDINARY" | jq -er '.version | numbers')
  stale_path="$STORE/endpoints/$stale_id.json"
  sudo test -f "$stale_path"
  sudo test ! -L "$stale_path"
  sudo jq -e --arg id "$stale_id" --arg machine "$ORDINARY" --argjson port "$STALE_PORT" \
    '.id == $id and .machine_id == $machine and .host_port == $port' "$stale_path" >/dev/null
  write_record "$ORDINARY" "${T}-fd-held" "$O_NS" "$version" local reader_remote source_fenced "" "$HELD_ID"
  sudo rm "$stale_path"
  sudo sync "$STORE/endpoints" "$STORE/stopped-moves"
  phase=held-listener-restart
  sudo systemctl restart briqyardd
  phase=held-listener-wait-daemon
  wait_daemon
}

held_listener_survived() {
  local pid
  phase=held-listener-new-pid
  pid=$(sudo systemctl show -p MainPID --value briqyardd) || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] && [ "$pid" != "$OLD_PID" ] || return 1
  phase=held-listener-endpoint-refusal
  move_unresolved "http://127.0.0.1:7420/v1/endpoints/$HELD_ID" || return 1
  phase=held-listener-start-refusal
  start_is_fenced "http://127.0.0.1:7420/v1/machines/$ORDINARY/start" || return 1
  phase=held-listener-retained-fds
  fd_fixture after "$HELD_PORT" "$STALE_PORT" "$HELD_INODE" "$STALE_INODE" || return 1
  phase=held-listener-stopped-record
  sudo jq -e '.state == "stopped" and .pid == 0' "$MACHINE_DIR/$ORDINARY.json" >/dev/null
}

sudo test -f "$MACHINE_DIR/$PARKED.json"
FLEET_TOUCHED=1
sudo systemctl stop briqyard-fleet
sudo systemctl stop briqyardd
sudo jq '.stopped_reason = "host"' "$MACHINE_DIR/$M.json" > "$WORK/$M.host-stopped.json"
sudo install -m 0600 "$WORK/$M.host-stopped.json" "$MACHINE_DIR/$M.json"
write_record "$M" "${T}-source" "$M_NS" "$M_VERSION" local reader_remote source_fenced
write_record "$PARKED" "${T}-parked" "$P_NS" "$P_VERSION" reader_remote local target_publishing
write_record "m_${T}-match" "$MATCH_OP" "${T}-ns-match" 0 reader_remote local target_aborted "$MATCH_GUID"
write_record "m_${T}-mismatch" "$MISMATCH_OP" "${T}-ns-mismatch" 0 reader_remote local target_aborted "$MISMATCH_GUID"
if [ -n "$PRIVATE_SUBNET" ]; then
  for dir in stopped-moves stopped-move-address-holds; do
    sudo test ! -e "$STORE/$dir/$PRIVATE_MACHINE.json"
    sudo test ! -L "$STORE/$dir/$PRIVATE_MACHINE.json"
  done
  JOURNAL_IDS="$JOURNAL_IDS $PRIVATE_MACHINE"
  HOLD_IDS="$HOLD_IDS $PRIVATE_MACHINE"
  sudo install -m 0600 "$WORK/private-host.json" "$STORE/stopped-moves/$PRIVATE_MACHINE.json"
  sudo install -m 0600 "$WORK/private-hold.json" "$STORE/stopped-move-address-holds/$PRIVATE_MACHINE.json"
  sudo sync "$STORE/stopped-moves/$PRIVATE_MACHINE.json" \
    "$STORE/stopped-move-address-holds/$PRIVATE_MACHINE.json" "$STORE/stopped-move-address-holds"
fi
sudo mv "$MACHINE_DIR/$PARKED.json" "$PARKED_RECORD"
sudo sync "$MACHINE_DIR/$M.json" "$MACHINE_DIR" "$STORE/stopped-moves"

phase=reader-recovery
sudo systemctl start briqyardd
wait_daemon
check "stopped source stays fenced with unchanged root and data backing and no startup boot" \
  'move_unresolved "http://127.0.0.1:7420/v1/machines/$M" && start_is_fenced "http://127.0.0.1:7420/v1/machines/$M/start" && no_boot_window && [ "$(sudo zfs get -H -o value guid "$POOL/m/$M/root" "$POOL/m/$M/data")" = "$source_guids" ]'
check "recordless target stays fenced and keeps its root and data backing" \
  'move_unresolved "http://127.0.0.1:7420/v1/machines/$PARKED" && [ "$(sudo zfs get -H -o value guid "$POOL/m/$PARKED/root" "$POOL/m/$PARKED/data")" = "$parked_guids" ]'
check "terminal private parent is reaped when its GUID matches" \
  'private_parent_absent "$MATCH_PARENT"'
check "terminal private parent is retained when its GUID differs" \
  'zfs_exists "$MISMATCH_PARENT"'

if [ -n "$PRIVATE_SUBNET" ]; then
  phase=private-receipts
  check "private receipts refuse out-of-order and busy reservations, then settle" \
    'python3 "$PRIVATE_FIXTURE" settle "$WORK"'
  if [ "$fail" -ne 0 ]; then suite_summary; exit; fi
  sudo systemctl stop briqyardd
  sudo systemctl start briqyardd
  wait_daemon
  ORDINARY=$(direct_briqyard machine run --image python:3.12-alpine --name "$T-ordinary" \
    --namespace "$O_NS" --memory 128 --readiness tcp:8080 \
    -- sh -c 'mkdir -p /www; echo stopped-move-reader >/www/index.html; exec python3 -m http.server 8080 -d /www' | machine_id)
  check "receipt replay after restart preserves reused ports and the ordinary namespace" \
    'private_receipts_replay'
  if [ "$fail" -ne 0 ]; then suite_summary; exit; fi
  prepare_held_listener_restart
  check "restart keeps the exact held PID 1 listener non-serving and drops the stale listener" \
    'held_listener_survived'
fi

phase=restore-control
sudo systemctl stop briqyardd
for id in $JOURNAL_IDS; do sudo rm -f "$STORE/stopped-moves/$id.json"; done
for id in $HOLD_IDS; do sudo rm -f "$STORE/stopped-move-address-holds/$id.json"; done
sudo mv "$SOURCE_RECORD" "$MACHINE_DIR/$M.json"
sudo mv "$PARKED_RECORD" "$MACHINE_DIR/$PARKED.json"
sudo sync "$MACHINE_DIR/$M.json" "$MACHINE_DIR/$PARKED.json" "$MACHINE_DIR" \
  "$STORE/stopped-moves" "$STORE/stopped-move-address-holds"
sudo systemctl start briqyardd
wait_daemon
sudo systemctl start briqyard-fleet
wait_fleet
SOURCE_RECORD=; PARKED_RECORD=
check "fleet has no stale custody latch" \
  'curl -fsS http://127.0.0.1:7430/v1/hosts | jq -e '\''length == 1 and .[0].id == "local" and ((.[0].stopped_move_custody // false) == false)'\'' >/dev/null'
DAEMON_TOUCHED=; FLEET_TOUCHED=; SOURCE_RECORD=; JOURNAL_IDS=; HOLD_IDS=
briqyard machine start "$M" >/dev/null
timeout 60 briqyard machine wait --for running "$M" >/dev/null
check "root and data files survive the stopped-reader fence" \
  '[ "$(briqyard machine exec "$M" -- cat /root/mark)" = root-mark ] && [ "$(briqyard machine exec "$M" -- cat /data/mark)" = data-mark ]'
if [ -z "$ORDINARY" ]; then
  ORDINARY=$(briqyard machine run --image alpine:3.20 --name "$T-ordinary" --namespace "$O_NS" --memory 128 -- sleep 3600 | machine_id)
else
  briqyard machine start "$ORDINARY" >/dev/null
fi
check "ordinary workload still boots and answers" \
  '[ "$(briqyard machine exec "$ORDINARY" -- hostname)" = "$T-ordinary" ]'
if [ "$BRIQYARD_NATIVE_STOPPED_MOVE_READER" = native-ci-upgrade ] && [ "$fail" = 0 ]; then
  . "$HARNESS/native-stopped-move-fallback.sh"
  compatible_reader_cycle "${1:?head release directory}" "${2-}"
fi
phase=cleanup
suite_summary
