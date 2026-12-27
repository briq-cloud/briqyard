#!/usr/bin/env bash
# Test-only exact-artifact two-host handover qualification.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
PREV=${1:?previous release}
HEAD_DIR=$(cd "${2:?candidate artifacts}" && pwd)
SUMS=${3:?previous release checksums}
SECOND=${4:?nested host command}
LOCAL_PROBE=${5:?local probe machine}
LOCAL_PROBE_NS=${6:?local probe namespace}
[[ "$PREV" = v0.2.33 ]] || { echo 'handover qualification requires v0.2.33' >&2; exit 2; }
[ -x "$SECOND" ] || { echo 'nested host command unavailable' >&2; exit 2; }
HARNESS=$(cd "$(dirname "$0")" && pwd)
export CARGO_TARGET_DIR
CARGO_TARGET_DIR=$(realpath -e "${CARGO_TARGET_DIR:-$PWD/target}")
[ -x "$CARGO_TARGET_DIR/release/scoped-execution-native" ] &&
  [ -s "$CARGO_TARGET_DIR/scoped-native-fleet-test" ] || {
  echo 'native handover qualification: scoped fixture build outputs unavailable' >&2; exit 2;
}
OUT=${RUNNER_TEMP:?}/handover-qualification
WORK=$(mktemp -d "$RUNNER_TEMP/handover-work.XXXXXX")
mkdir -m 0700 -p "$OUT"
chmod 0700 "$OUT"
rm -f "$OUT/stop"
umask 077
MONITOR_PID=
PROTECTION_DIRECTORY=
LOCAL_NS=handover-ticket-local-$$
REMOTE_NS=handover-ticket-fc2-$$
REMOTE_PROBE_NS=handover-probe-fc2-$$
LOCAL_BLOCKER=
LOCAL_REFUSED=
REMOTE_BLOCKER=
REMOTE_REFUSED=
REMOTE_PROBE=
LEAK_NS=handover-leak-local-$$
CHURN_PIDS=()
QUALIFICATION_PASSED=0
PHASE=guard
remove_local_namespace() {
  local snapshot
  snapshot=$(briqyard namespace ls) || return 1
  printf '%s\n' "$snapshot" | jq -e 'type == "array"' >/dev/null || return 1
  if printf '%s\n' "$snapshot" | jq -e --arg ns "$LOCAL_NS" 'any(.[]; .id == $ns)' >/dev/null; then
    briqyard namespace rm "$LOCAL_NS" >/dev/null 2>&1 || return 1
    snapshot=$(briqyard namespace ls) || return 1
    printf '%s\n' "$snapshot" | jq -e 'type == "array"' >/dev/null || return 1
    if printf '%s\n' "$snapshot" | jq -e --arg ns "$LOCAL_NS" 'any(.[]; .id == $ns)' >/dev/null; then
      return 1
    fi
  fi
}
start_link_churn() {
  local i
  rm -f "$WORK/churn.stop"
  # Enough links that one `ip -d link show` takes several netlink messages.
  for i in $(seq 1 120); do sudo ip link add "lkst$i" type bridge; done
  for i in 1 2 3 4; do
    sudo bash -c 'while [ ! -e "$1" ]; do ip link add "$2" type bridge; ip link del "$2"; done' _ \
      "$WORK/churn.stop" "lkch$i" >/dev/null 2>&1 &
    CHURN_PIDS+=("$!")
  done
}
stop_link_churn() {
  local i
  [ "${#CHURN_PIDS[@]}" != 0 ] || return 0
  touch "$WORK/churn.stop"
  wait "${CHURN_PIDS[@]}" 2>/dev/null
  CHURN_PIDS=()
  for i in $(seq 1 120); do sudo ip link del "lkst$i" 2>/dev/null || true; done
}
remove_remote_namespace() {
  local namespace=$1 snapshot
  snapshot=$(remote_cli namespace ls) || return 1
  printf '%s\n' "$snapshot" | jq -e 'type == "array"' >/dev/null || return 1
  if printf '%s\n' "$snapshot" | jq -e --arg ns "$namespace" 'any(.[]; .id == $ns)' >/dev/null; then
    remote_cli namespace rm "$namespace" >/dev/null 2>&1 || return 1
    snapshot=$(remote_cli namespace ls) || return 1
    printf '%s\n' "$snapshot" | jq -e 'type == "array"' >/dev/null || return 1
    if printf '%s\n' "$snapshot" | jq -e --arg ns "$namespace" 'any(.[]; .id == $ns)' >/dev/null; then
      return 1
    fi
  fi
}
cleanup() {
  local rc=$?
  trap - EXIT
  set +e
  if [ "$rc" != 0 ]; then
    local helper=$HARNESS/native-handover-evidence.py
    python3 "$helper" diagnostic < "$WORK/step.stderr" > "$WORK/step-diagnostic.json"
    sudo timeout 10 journalctl -u briqyardd -n 128 --no-pager -o cat 2>/dev/null |
      python3 "$helper" diagnostic > "$WORK/local-journal.json"
    timeout 10 "$SECOND" journalctl -u briqyardd -n 128 --no-pager -o cat 2>/dev/null |
      python3 "$helper" diagnostic > "$WORK/fc2-journal.json"
    python3 - "$WORK" "$PHASE" "$rc" <<'PY' > native-logs/handover-failure.json
import json,sys
from pathlib import Path
root=Path(sys.argv[1])
def diagnostic(name):
    try:
        return json.loads((root/name).read_bytes())
    except (OSError,ValueError):
        return None
print(json.dumps({'schema':1,'phase':sys.argv[2],'exitCode':int(sys.argv[3]),
                  'step':diagnostic('step-diagnostic.json'),
                  'journals':{'local':diagnostic('local-journal.json'),
                              'fc2':diagnostic('fc2-journal.json')}},sort_keys=True))
PY
  fi
  if [ -n "$MONITOR_PID" ]; then
    touch "$OUT/stop" || rc=1
    wait "$MONITOR_PID" || rc=1
    MONITOR_PID=
  fi
  stop_link_churn || rc=1
  briqyard namespace rm "$LEAK_NS" >/dev/null 2>&1 || true
  for id in "$LOCAL_BLOCKER" "$LOCAL_REFUSED"; do
    [ -n "$id" ] || continue
    briqyard machine rm "$id" >/dev/null 2>&1 || rc=1
  done
  remove_local_namespace || rc=1
  for id in "$REMOTE_BLOCKER" "$REMOTE_REFUSED" "$REMOTE_PROBE"; do
    [ -n "$id" ] || continue
    "$SECOND" env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=mixed-fc2-token \
      briqyard machine rm "$id" >/dev/null 2>&1 || rc=1
  done
  remove_remote_namespace "$REMOTE_NS" || rc=1
  remove_remote_namespace "$REMOTE_PROBE_NS" || rc=1
  if [ -n "$PROTECTION_DIRECTORY" ] && sudo test -s "$PROTECTION_DIRECTORY/handover.json"; then
    RUNNER_ENVIRONMENT=github-hosted bash "$HARNESS/scoped-execution-native.sh" \
      handover-cleanup "$PROTECTION_DIRECTORY" || rc=1
  fi
  rm -rf "$WORK" || rc=1
  if [ -f "$OUT/qualification-evidence.json" ]; then
    python3 - "$OUT/qualification-evidence.json" "$OUT/qualification.json" "$QUALIFICATION_PASSED" "$rc" <<'PY' || rc=1
import hashlib,json,sys
from pathlib import Path
result=json.loads(Path(sys.argv[1]).read_text())
result['cleanupVerified']=sys.argv[4]=='0'
result['passed']=result['passed'] and sys.argv[3]=='1' and result['cleanupVerified']
Path(sys.argv[2]).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
PY
    if [ -f "$OUT/qualification.json" ]; then
      install -m 0644 "$OUT/qualification.json" native-logs/handover-qualification.json || rc=1
    fi
  fi
  if [ "$rc" != 0 ]; then
    echo "native handover qualification: failed at phase=$PHASE" >&3
  elif [ "$QUALIFICATION_PASSED" = 1 ]; then
    echo 'native handover qualification: exact artifacts, real refused-start tickets, renewable receipt, timing and verified cleanup passed'
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
exec 3>&2 2>"$WORK/step.stderr"

ticket_path_local=/var/lib/briqyard/state/execution-namespace-fence/state.json
ticket_path_remote=/var/lib/briqyard/state/execution-namespace-fence/state.json
ticket_snapshot() {
  local host=$1 path=$2 output=$3
  if [ "$host" = local ]; then
    if sudo test -f "$path"; then sudo python3 "$HARNESS/native-handover-evidence.py" tickets "$path" > "$output"; else echo '{"pending":{}}' > "$output"; fi
  else
    "$SECOND" bash -c 'if test -f "$1"; then python3 /tmp/native-handover-evidence.py tickets "$1"; else printf "{\"pending\":{}}\n"; fi' _ "$path" > "$output"
  fi
}
remote_cli() {
  "$SECOND" env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=mixed-fc2-token briqyard "$@"
}
unprotected_probe() {
  local host=$1 machine=$2 namespace=$3 output=$4
  if [ "$host" = local ]; then
    sudo python3 "$HARNESS/native-handover-evidence.py" unprotected "$ticket_path_local" \
      /var/lib/briqyard/state/execution-idle-protection --machine "$machine" --namespace "$namespace" > "$output"
  else
    "$SECOND" python3 /tmp/native-handover-evidence.py unprotected "$ticket_path_remote" \
      /var/lib/briqyard/state/execution-idle-protection --machine "$machine" --namespace "$namespace" > "$output"
  fi
}
clean_source_state() {
  local host=$1 output=$2
  if [ "$host" = local ]; then
    sudo python3 "$HARNESS/native-handover-evidence.py" clean-state "$ticket_path_local" \
      /var/lib/briqyard/state/execution-idle-protection > "$output"
  else
    "$SECOND" python3 /tmp/native-handover-evidence.py clean-state "$ticket_path_remote" \
      /var/lib/briqyard/state/execution-idle-protection > "$output"
  fi
}
remote_receipts_empty() {
  "$SECOND" python3 /tmp/native-handover-evidence.py empty-receipts \
    /var/lib/briqyard/state/execution-idle-protection > "$1"
}
live_daemon_sha() {
  local -a run=(sudo)
  if [ "$1" = fc2 ]; then run=("$SECOND"); fi
  "${run[@]}" bash -c 'pid=$(systemctl show --property=MainPID --value briqyardd.service)
    [[ "$pid" =~ ^[1-9][0-9]+$ ]] && sha256sum "/proc/$pid/exe"' | awk '{print $1}'
}
await_created() {
  local host=$1 machine=$2 state deadline=$((SECONDS + 30))
  local -a client=(briqyard)
  if [ "$host" = fc2 ]; then
    client=("$SECOND" env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=mixed-fc2-token briqyard)
  fi
  while (( SECONDS < deadline )); do
    state=$(timeout 5 "${client[@]}" machine get "$machine" | jq -er .state) || return 1
    case "$state" in
      created) return 0 ;;
      creating) sleep 0.2 ;;
      *) echo 'refusal fixture machine left creating without reaching created' >&2; return 1 ;;
    esac
  done
  echo 'refusal fixture machine did not reach created before its deadline' >&2
  return 1
}
refused_start() {
  local result
  if result=$("$@" 2>&1); then
    echo 'full-host ordinary start unexpectedly succeeded' >&2; return 1
  fi
  grep -qi capacity <<< "$result" || { echo 'ordinary refusal was not capacity' >&2; return 1; }
}
local_sha=$(awk '$2 == "briqyardd-linux-x86_64" {print $1}' "$SUMS")
[[ "$local_sha" =~ ^[a-f0-9]{64}$ ]] || { echo 'previous daemon digest missing' >&2; exit 1; }
candidate_sha=$(awk '$2 == "briqyardd-linux-x86_64" {print $1}' "$HEAD_DIR/SHA256SUMS-x86_64")
[[ "$candidate_sha" =~ ^[a-f0-9]{64}$ ]] || { echo 'candidate daemon digest missing' >&2; exit 1; }
(cd "$HEAD_DIR" && sha256sum -c SHA256SUMS-x86_64 >/dev/null)
PHASE=previous-artifact-check
local_old=$(live_daemon_sha local)
remote_old=$(live_daemon_sha fc2)
[ "$local_old" = "$local_sha" ] && [ "$remote_old" = "$local_sha" ] || {
  echo 'both source hosts must run the exact published v0.2.33 daemon' >&2; exit 1;
}

PHASE=second-host-artifact-staging
probe_dir=$RUNNER_TEMP/two-host-probe
scp_opts=(-i "$probe_dir/key" -P 2222 -o UserKnownHostsFile="$probe_dir/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes)
scp "${scp_opts[@]}" "$HARNESS/native-handover-evidence.py" "ubuntu@127.0.0.1:/tmp/native-handover-evidence.py"
REMOTE_RELEASE=/var/lib/briqyard/handover-release
"$SECOND" install -d -m 0755 "$REMOTE_RELEASE"
scp "${scp_opts[@]}" "$HEAD_DIR"/* "ubuntu@127.0.0.1:/tmp/"
"$SECOND" bash -c 'install -d -m 0755 "$1"; for f in /tmp/briqyard*-linux-x86_64 /tmp/firecracker-checked-linux-x86_64.tar.gz /tmp/nested-* /tmp/SHA256SUMS-x86_64; do [ ! -f "$f" ] || install -m 0644 "$f" "$1/"; done' _ "$REMOTE_RELEASE"
"$SECOND" bash -c 'cd "$1" && sha256sum -c SHA256SUMS-x86_64 >/dev/null' _ "$REMOTE_RELEASE"
R=/var/lib/briqyard-fleet/handover-release
sudo install -d -m 0755 "$R"
sudo cp "$HEAD_DIR"/* "$R/"
sudo bash -c 'cd "$1" && sha256sum -c SHA256SUMS-x86_64 >/dev/null' _ "$R"

PHASE=real-protection-fixture-prepare
sudo python3 "$HARNESS/native-handover-evidence.py" daemon > "$WORK/prepare.daemon-before.json"
RUNNER_ENVIRONMENT=github-hosted bash "$HARNESS/scoped-execution-native.sh" handover-prepare
sudo python3 "$HARNESS/native-handover-evidence.py" daemon > "$WORK/prepare.daemon-after.json"
python3 "$HARNESS/native-handover-evidence.py" compare-daemons \
  "$WORK/prepare.daemon-before.json" "$WORK/prepare.daemon-after.json" > "$WORK/prepare.daemon-transition.json"
[ "$(live_daemon_sha local)" = "$local_sha" ] || { echo 'prepared source daemon digest mismatch' >&2; exit 1; }
PROTECTION_DIRECTORY=$(<"$RUNNER_TEMP/handover-protection-directory")
[[ "$PROTECTION_DIRECTORY" =~ ^/var/lib/briqyard/scoped-native\.[A-Za-z0-9]+$ ]] || {
  echo 'prepared scoped fixture directory unavailable' >&2; exit 1;
}

PHASE=refusal-ticket-baseline
ticket_snapshot local "$ticket_path_local" "$WORK/local.before.json"
ticket_snapshot fc2 "$ticket_path_remote" "$WORK/fc2.before.json"
python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/local.before.json" "$WORK/local.before.json" --new 0 >/dev/null
python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/fc2.before.json" "$WORK/fc2.before.json" --new 0 >/dev/null
clean_source_state local "$WORK/local.source-clean.json"
clean_source_state fc2 "$WORK/fc2.source-clean.json"

PHASE=remote-probe-machine
REMOTE_PROBE=$(remote_cli machine run --namespace "$REMOTE_PROBE_NS" --name probe --image alpine:3.20 \
  --memory 128 --sleep never -- /bin/sleep 3600 | jq -er .id)
unprotected_probe local "$LOCAL_PROBE" "$LOCAL_PROBE_NS" "$WORK/local.probe-unprotected-before.json"
unprotected_probe fc2 "$REMOTE_PROBE" "$REMOTE_PROBE_NS" "$WORK/fc2.probe-unprotected-before.json"
PHASE=old-local-blocker-create
LOCAL_BLOCKER=$(briqyard machine run --namespace "$LOCAL_NS" --name blocker --image alpine:3.20 \
  --vcpus 8 --memory 8192 --sleep never -- /bin/sleep 3600 | jq -er .id)
PHASE=old-local-refused-create
LOCAL_REFUSED=$(briqyard machine run --namespace "$LOCAL_NS" --name refused --image alpine:3.20 \
  --vcpus 4 --memory 4096 --sleep never --no-start -- /bin/sleep 3600 | jq -er .id)
PHASE=old-local-refused-await-created
await_created local "$LOCAL_REFUSED"
PHASE=old-local-start-refusal
refused_start briqyard machine start "$LOCAL_REFUSED"
PHASE=old-fc2-blocker-create
REMOTE_BLOCKER=$(remote_cli machine run --namespace "$REMOTE_NS" --name blocker --image alpine:3.20 \
  --vcpus 3 --memory 3072 --sleep never -- /bin/sleep 3600 | jq -er .id)
PHASE=old-fc2-refused-create
REMOTE_REFUSED=$(remote_cli machine run --namespace "$REMOTE_NS" --name refused --image alpine:3.20 \
  --vcpus 1 --memory 1024 --sleep never --no-start -- /bin/sleep 3600 | jq -er .id)
PHASE=old-fc2-refused-await-created
await_created fc2 "$REMOTE_REFUSED"
PHASE=old-fc2-start-refusal
refused_start remote_cli machine start "$REMOTE_REFUSED"
PHASE=old-local-ticket-snapshot
ticket_snapshot local "$ticket_path_local" "$WORK/local.ticketed.json"
PHASE=old-fc2-ticket-snapshot
ticket_snapshot fc2 "$ticket_path_remote" "$WORK/fc2.ticketed.json"
PHASE=old-local-ticket-delta
python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/local.before.json" "$WORK/local.ticketed.json" --new 1 > "$WORK/local-ticket-delta.json"
PHASE=old-fc2-ticket-delta
python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/fc2.before.json" "$WORK/fc2.ticketed.json" --new 1 > "$WORK/fc2-ticket-delta.json"
PHASE=old-ticketed-probes-unprotected
unprotected_probe local "$LOCAL_PROBE" "$LOCAL_PROBE_NS" "$WORK/local.probe-unprotected-ticketed.json"
unprotected_probe fc2 "$REMOTE_PROBE" "$REMOTE_PROBE_NS" "$WORK/fc2.probe-unprotected-ticketed.json"

PHASE=exec-observer
LOCAL_COMMAND=(env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=upgrade-ci-token briqyard machine exec --no-wake "$LOCAL_PROBE" -- /bin/true)
REMOTE_COMMAND=("$SECOND" env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=mixed-fc2-token \
  briqyard machine exec --no-wake "$REMOTE_PROBE" -- /bin/true)
MONITOR_ARGS=()
for arg in "${LOCAL_COMMAND[@]}"; do MONITOR_ARGS+=(--local-arg="$arg"); done
for arg in "${REMOTE_COMMAND[@]}"; do MONITOR_ARGS+=(--remote-arg="$arg"); done
python3 "$HARNESS/native-handover-evidence.py" monitor "$WORK/samples.jsonl" "$OUT/stop" \
  "${MONITOR_ARGS[@]}" > /dev/null &
MONITOR_PID=$!
python3 "$HARNESS/native-handover-evidence.py" baseline "$WORK/samples.jsonl"

PHASE=real-renewable-callback
RUNNER_ENVIRONMENT=github-hosted bash "$HARNESS/scoped-execution-native.sh" \
  handover-protect "$PROTECTION_DIRECTORY"
sudo python3 - "$PROTECTION_DIRECTORY/handover-protection.json" "$ticket_path_local" <<'PY' > "$WORK/protection.json"
import hashlib,json,sys
from pathlib import Path
path=Path(sys.argv[1]); value=json.loads(path.read_bytes())
assert value.get('schema') == 1 and value.get('operation') == 'renewable_callback_guest_passed'
assert value.get('receipts') and all(isinstance(row.get('expiresAtMs'),int) for row in value['receipts'])
assert all(row.get('operationEnvelopeMs') == 80000 for row in value['receipts'])
expiry=max(row['expiresAtMs'] for row in value['receipts'])
fence=json.loads(Path(sys.argv[2]).read_bytes())
namespace_expiry=max(fence['protected_until_ms'].values(),default=0)
print(json.dumps({'operation':value['operation'],'receiptCount':len(value['receipts']),
                  'receiptSetSha256':hashlib.sha256(path.read_bytes()).hexdigest(),
                  'operationEnvelopeMs':80000,
                  'latestExpiryMs':expiry,
                  'protectionDeadlineMs':max(expiry,namespace_expiry+5001)},
                 sort_keys=True))
PY
unprotected_probe local "$LOCAL_PROBE" "$LOCAL_PROBE_NS" "$WORK/local.probe-unprotected-receipted.json"
unprotected_probe fc2 "$REMOTE_PROBE" "$REMOTE_PROBE_NS" "$WORK/fc2.probe-unprotected-receipted.json"
remote_receipts_empty "$WORK/fc2.receipts-empty-after-callback.json"

candidate_local="file://$R"
candidate_remote="file://$REMOTE_RELEASE"
daemon_snapshot() {
  local host=$1 output=$2
  if [ "$host" = local ]; then sudo python3 "$HARNESS/native-handover-evidence.py" daemon > "$output"
  else "$SECOND" python3 /tmp/native-handover-evidence.py daemon > "$output"; fi
}
upgrade() {
  local host=$1 hop=$2 release=$3
  daemon_snapshot "$host" "$WORK/$host.$hop.process-before.json"
  local end_ns
  python3 "$HARNESS/native-handover-evidence.py" mark "$WORK/marks.jsonl" "$host" "$hop" start > /dev/null
  if ! env BRIQYARD_URL=http://127.0.0.1:7430 briqyard host upgrade "$host" --release "$release" >/dev/null 2>&1; then
    echo "native handover qualification: $host $hop upgrade refused" >&2; return 1
  fi
  end_ns=$(python3 "$HARNESS/native-handover-evidence.py" mark "$WORK/marks.jsonl" "$host" "$hop" end)
  daemon_snapshot "$host" "$WORK/$host.$hop.process-after.json"
  python3 "$HARNESS/native-handover-evidence.py" compare-daemons \
    "$WORK/$host.$hop.process-before.json" "$WORK/$host.$hop.process-after.json" \
    > "$WORK/$host.$hop.process-transition.json"
  python3 "$HARNESS/native-handover-evidence.py" await-success "$WORK/samples.jsonl" "$host" "$end_ns" \
    --timeout 30 > "$WORK/$host.$hop.ready-probe.json"
  local sha
  sha=$(live_daemon_sha "$host")
  [ "$sha" = "$candidate_sha" ] || { echo "native handover qualification: $host exact candidate digest mismatch" >&2; return 1; }
  local ticket_before=$WORK/$host.ticketed.json expected_removed=0
  case "$host.$hop" in
    local.second) ticket_before=$WORK/local.leaked.json ;;
    fc2.second) ticket_before=$WORK/fc2.first.json ;;
    local.third) ticket_before=$WORK/local.second.json ;;
  esac
  ticket_snapshot "$host" "$([ "$host" = local ] && echo "$ticket_path_local" || echo "$ticket_path_remote")" "$WORK/$host.$hop.json"
  python3 "$HARNESS/native-handover-evidence.py" compare "$ticket_before" "$WORK/$host.$hop.json" \
    --new 0 --removed "$expected_removed" > "$WORK/$host.$hop.tickets.json"
  local probe_machine=$LOCAL_PROBE probe_namespace=$LOCAL_PROBE_NS
  if [ "$host" = fc2 ]; then
    probe_machine=$REMOTE_PROBE
    probe_namespace=$REMOTE_PROBE_NS
  fi
  unprotected_probe "$host" "$probe_machine" "$probe_namespace" "$WORK/$host.probe-unprotected-$hop.json"
  if [ "$host" = fc2 ]; then remote_receipts_empty "$WORK/fc2.receipts-empty-$hop.json"; fi
}

drain_receipt() {
  local hop=$1 expiry
  shift
  expiry=$(jq -er '.protectionDeadlineMs' "$WORK/protection.json")
  sudo timeout 15 journalctl -b -u briqyardd.service -n 512 --no-pager \
    --output=json --output-fields=MESSAGE,_PID,_BOOT_ID |
    python3 "$HARNESS/native-handover-evidence.py" drain \
      "$WORK/local.$hop.process-before.json" "$WORK/local.$hop.process-after.json" \
      --hop "$hop" --expiry-ms "$expiry" "$@" > "$WORK/local-$hop-drain.json"
}

PHASE=first-candidate-handover
upgrade fc2 first "$candidate_remote"
upgrade local first "$candidate_local"
PHASE=local-first-daemon-drain
drain_receipt first
PHASE=fc2-first-exec-bound
python3 "$HARNESS/native-handover-evidence.py" hop "$WORK/samples.jsonl" "$WORK/marks.jsonl" fc2 first --min-ms 0 --max-ms 20000 > "$WORK/fc2-first.json"
PHASE=local-first-exec-bound
python3 "$HARNESS/native-handover-evidence.py" hop "$WORK/samples.jsonl" "$WORK/marks.jsonl" local first \
  --min-ms 0 --max-ms 100000 > "$WORK/local-first.json"

PHASE=candidate-refusals
await_created local "$LOCAL_REFUSED"
await_created fc2 "$REMOTE_REFUSED"
refused_start briqyard machine start "$LOCAL_REFUSED"
refused_start remote_cli machine start "$REMOTE_REFUSED"
ticket_snapshot local "$ticket_path_local" "$WORK/local.candidate-refused.json"
ticket_snapshot fc2 "$ticket_path_remote" "$WORK/fc2.candidate-refused.json"
for host in local fc2; do
  python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/$host.first.json" \
    "$WORK/$host.candidate-refused.json" --new 0 > "$WORK/$host.candidate-refusal-delta.json"
done

PHASE=new-kind-leak
# The exact release, no fault injection: destroy an empty namespace while other links change,
# until `ip link show` answers with an interrupted dump.
direct=(env BRIQYARD_URL=http://127.0.0.1:7420 BRIQYARD_TOKEN=upgrade-ci-token briqyard)
start_link_churn
LEAKED=0
since=$(date +%s)
for attempt in $(seq 1 400); do
  id=$("${direct[@]}" machine run --namespace "$LEAK_NS" --name leak --image alpine:3.20 \
    --memory 128 --sleep never --no-start -- /bin/sleep 60 | jq -er .id)
  for _ in $(seq 1 100); do
    [ "$("${direct[@]}" machine get "$id" | jq -er .state)" = creating ] || break
    sleep 0.2
  done
  "${direct[@]}" machine rm "$id" >/dev/null
  if ! "${direct[@]}" namespace rm "$LEAK_NS" >/dev/null 2>&1; then
    sleep 1
    said=$(sudo journalctl -u briqyardd --since "@$since" --no-pager -o cat)
    grep -q 'complete ip link inventory' <<< "$said" || { echo 'namespace removal failed otherwise' >&2; exit 1; }
    LEAKED=$attempt
    break
  fi
done
stop_link_churn
[ "$LEAKED" != 0 ] || { echo 'no interrupted link listing was met' >&2; exit 1; }
"${direct[@]}" namespace rm "$LEAK_NS" >/dev/null
ticket_snapshot local "$ticket_path_local" "$WORK/local.leaked.json"
python3 "$HARNESS/native-handover-evidence.py" compare "$WORK/local.candidate-refused.json" \
  "$WORK/local.leaked.json" --new 1 > "$WORK/local.leak-delta.json"
echo "native handover qualification: one ticket leaked by namespace removal $LEAKED" >&3

PHASE=same-build-handover-with-new-ticket
upgrade local second "$candidate_local"
upgrade fc2 second "$candidate_remote"
PHASE=local-second-daemon-drain
drain_receipt second --fallback
PHASE=local-second-exec-bound
python3 "$HARNESS/native-handover-evidence.py" hop "$WORK/samples.jsonl" "$WORK/marks.jsonl" local second --min-ms 60000 --max-ms 100000 > "$WORK/local-second.json"
PHASE=fc2-second-exec-bound
python3 "$HARNESS/native-handover-evidence.py" hop "$WORK/samples.jsonl" "$WORK/marks.jsonl" fc2 second --min-ms 0 --max-ms 20000 > "$WORK/fc2-second.json"
echo "native handover qualification: with the new ticket: drain $(jq -c . "$WORK/local-second-drain.json") exec $(jq -c . "$WORK/local-second.json")" >&3
PHASE=quiet-same-build-handover
upgrade local third "$candidate_local"
PHASE=local-third-daemon-drain
drain_receipt third
PHASE=local-third-exec-bound
python3 "$HARNESS/native-handover-evidence.py" hop "$WORK/samples.jsonl" "$WORK/marks.jsonl" local third --min-ms 0 --max-ms 20000 > "$WORK/local-third.json"
echo "native handover qualification: the hand-over after: drain $(jq -c . "$WORK/local-third-drain.json") exec $(jq -c . "$WORK/local-third.json")" >&3
touch "$OUT/stop"
wait "$MONITOR_PID"
MONITOR_PID=
PHASE=receipt
python3 - "$WORK" "$OUT/qualification-evidence.json" "$candidate_sha" "$LEAKED" <<'PY'
import hashlib,json,sys
from pathlib import Path
work=Path(sys.argv[1])
out={'schema':1,'kind':'native-handover-qualification','previous':'v0.2.33',
     'candidateDaemonSha256':sys.argv[3],
     'protection':json.loads((work/'protection.json').read_text()),
     'protectedHostDaemonDrain':{hop:json.loads((work/f'local-{hop}-drain.json').read_text())
                                 for hop in ('first','second','third')},
     'newTicketLeak':{'attempts':int(sys.argv[4]),'added':len(json.loads((work/'local.leak-delta.json').read_text())['added'])},
     'thirdHop':json.loads((work/'local-third.json').read_text()),
     'firstHop':[json.loads((work/'fc2-first.json').read_text()),json.loads((work/'local-first.json').read_text())],
     'secondHop':[json.loads((work/'local-second.json').read_text()),json.loads((work/'fc2-second.json').read_text())],
     'preparationProcessReplacement':json.loads((work/'prepare.daemon-transition.json').read_text()),
     'processReplacements':{host:{hop:json.loads((work/f'{host}.{hop}.process-transition.json').read_text())
                                 for hop in ('first','second')} for host in ('local','fc2')}}
for host in ('local','fc2'):
    before=json.loads((work/f'{host}.before.json').read_text())
    ticketed=json.loads((work/f'{host}.ticketed.json').read_text())
    first=json.loads((work/f'{host}.first.json').read_text())
    second=json.loads((work/f'{host}.second.json').read_text())
    out.setdefault('pendingTickets',{})[host]={
        'beforeCount':len(before),'refusedStartCount':len(ticketed),
        'firstHandoverCount':len(first),'candidateRefusalAddedCount':0,'secondHandoverCount':len(second),
        'refusedStartSha256':hashlib.sha256(json.dumps(ticketed,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        'firstHandoverSha256':hashlib.sha256(json.dumps(first,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
        'secondHandoverSha256':hashlib.sha256(json.dumps(second,sort_keys=True,separators=(',',':')).encode()).hexdigest()}
out['probeUnprotected']={host:all(
    json.loads((work/f'{host}.probe-unprotected-{phase}.json').read_text())['unprotected']
    for phase in ('before','ticketed','receipted','first','second')) for host in ('local','fc2')}
out['remoteReceiptDirectoryEmpty']=all(
    json.loads((work/f'fc2.receipts-empty-{phase}.json').read_text())['empty']
    for phase in ('after-callback','first','second'))
out['passed']=True
Path(sys.argv[2]).write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
PY
QUALIFICATION_PASSED=1
