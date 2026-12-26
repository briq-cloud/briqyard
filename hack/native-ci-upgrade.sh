#!/usr/bin/env bash
# The upgrade a production host goes through (ADR 0107): install the previous published release's
# own artifacts through its own bootstrap, give the host state and history, upgrade it in place
# to this head through the fleet's `host upgrade` (ADR 0027), and check what came through.
#
#   hack/native-ci-upgrade.sh <previous tag, v0.1.23> <head release directory>
#
# The head directory holds what a release holds for x86_64: briqyardd, briqyard, briqyard-fleet,
# briqyard-init (each `<name>-linux-x86_64`), firecracker-checked-linux-x86_64.tar.gz and
# SHA256SUMS-x86_64 covering them. Disposable GitHub-hosted runner only: it replaces the host's
# briqyard, stops Docker and leaves thousands of cgroups behind. Needs git, curl, jq, python3-yaml, sshd.
#   NATIVE_UPGRADE_API_DOWN_MAX   longest time the daemon's API may be silent (default 30 s)
#   NATIVE_UPGRADE_ENDPOINT_GAP_MAX  longest gap in an endpoint served throughout (default 10 s)
#   NATIVE_UPGRADE_LEAVES         idle machine cgroups left on the host before the upgrade (default 6500)
set -uo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
PREV=${1:?previous release tag}
HEAD_DIR=$(cd "${2:?head release directory}" && pwd)
[[ "$PREV" =~ ^v[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "previous: $PREV is not a release tag" >&2; exit 2; }
HARNESS=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d)
API_DOWN_MAX=${NATIVE_UPGRADE_API_DOWN_MAX:-30}
GAP_MAX=${NATIVE_UPGRADE_ENDPOINT_GAP_MAX:-10}
LEAVES=${NATIVE_UPGRADE_LEAVES:-6500}
export NATIVE_UPGRADE_NESTED=${NATIVE_UPGRADE_NESTED:-0}
case "$NATIVE_UPGRADE_NESTED" in 0) CLASSES= ;; 1) CLASSES=nested ;; *) exit 2 ;; esac
SEALED_SIBLINGS=${NATIVE_UPGRADE_SEALED_SIBLINGS:-0}
case "$SEALED_SIBLINGS" in 0|1) ;; *) exit 2 ;; esac
NS=upgrade-ci
PARENT=/sys/fs/cgroup/firecracker
TOKEN=upgrade-ci-token
REPO=https://github.com/briq-cloud/briqyard
REL_URL=$REPO/releases/download/$PREV
FLEET=http://127.0.0.1:7430
export BRIQYARD_TOKEN=$TOKEN   # both fixture APIs require authentication
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
. "$HARNESS/suite-end.sh"
die() { echo "SETUP FAILED: $*" >&2; exit 1; }
fleet() { env BRIQYARD_URL=$FLEET briqyard "$@"; }
dapi() { curl -fsS -H "Authorization: Bearer $TOKEN" "$@"; }
hostf() { dapi "$FLEET/v1/hosts" | jq -r ".[] | select(.id == \"local\") | $1"; }
leaves() { sudo find "$PARENT" -mindepth 1 -maxdepth 1 -type d -name 'm-*' | wc -l; }
made() { sudo find "$PARENT" -mindepth 1 -maxdepth 1 -type d -name 'm-5ca1*' | wc -l; }
cgdir() { echo "$PARENT/${1//_/-}"; }
# A machine's VMM, by what outlives a pid: the pid and its start time, from the machine's cgroup.
vmm() {
  local p
  for p in $(sudo cat "$(cgdir "$1")/cgroup.procs" 2>/dev/null | sort -n); do
    echo "$p:$(awk '{print $22}' "/proc/$p/stat" 2>/dev/null)"
  done | paste -sd, -
}
wait_running() { briqyard machine wait --for running "$1" >/dev/null; }
daemon_version() { briqyardd --version | awk '{print $2}'; }
ready() { for _ in $(seq 1 90); do briqyard machine exec "$1" -- pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
PROBES=()
MOVE_PROBE_FILE=
MOVE_PROBE_MARKER=
cleanup_move_probe() {
  [ -n "$MOVE_PROBE_FILE" ] || return 0
  if sudo test "$MOVE_PROBE_MARKER" -ef "$MOVE_PROBE_FILE"; then
    sudo rm -- "$MOVE_PROBE_MARKER" || return 1
  fi
  sudo rm -- "$MOVE_PROBE_FILE" || return 1
  sudo sync "${MOVE_PROBE_MARKER%/*}" || return 1
  MOVE_PROBE_FILE=
}
cleanup() {
  local rc=$?
  set +e
  cleanup_move_probe || rc=1
  for p in "${PROBES[@]}"; do kill "$p" 2>/dev/null; done
  sudo sh -c "cd $PARENT 2>/dev/null && find . -mindepth 1 -maxdepth 1 -type d -name 'm-5ca1*' | xargs -r rmdir 2>/dev/null"
  sudo journalctl -u briqyardd -u briqyard-fleet --no-pager -n 80 > "$WORK/journal-tail.log" 2>&1
  if [ "$rc" != 0 ]; then echo '--- journal tail'; cat "$WORK/journal-tail.log"; fi
  if [ -f "$RUNNER_TEMP/two-host-probe/pid" ] && [ -f "$RUNNER_TEMP/two-host-probe/pid-start" ]; then
    sudo python3 - "$RUNNER_TEMP/two-host-probe" <<'PYQEMU' || rc=1
import os,signal,sys,time
from pathlib import Path
root=Path(sys.argv[1]); pid=int((root/'pid').read_text())
expected=(root/'pid-start').read_text().strip()
def alive():
    try:
        fields=Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
        return fields[19] == expected and fields[0] != 'Z'
    except FileNotFoundError: return False
for sig,budget in ((signal.SIGTERM,10),(signal.SIGKILL,3)):
    if not alive(): break
    try: os.kill(pid,sig)
    except ProcessLookupError: break
    deadline=time.monotonic()+budget
    while alive() and time.monotonic()<deadline: time.sleep(.1)
if alive(): raise SystemExit(1)
PYQEMU
  fi
  suite_early_end "$rc"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

# Require the complete candidate class before fixture mutation in exact artifact mode.
if [ "$NATIVE_UPGRADE_NESTED" = 1 ]; then
  python3 - "$HARNESS" "$HEAD_DIR" <<'PY' || die "candidate nested assets"
import importlib.util,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location('mixed',Path(sys.argv[1])/'native-mixed-contract.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m.nested_assets(sys.argv[2])
PY
fi
# Enable nested KVM before starting any machine; the probe may reload its vendor module.
KEEP_SECOND_HOST=1 bash "$HARNESS/native-two-host-probe.sh" || die "two-host environment gate"

echo "== the previous release, $PREV, installed from its published artifacts"
git -c advice.detachedHead=false clone -q --depth 1 --branch "$PREV" "$REPO" "$WORK/previous" || die "cannot clone $PREV"
curl -fsSL "$REL_URL/SHA256SUMS-x86_64" -o "$WORK/prev.sums" || die "$PREV has no SHA256SUMS-x86_64"
OLD_INIT=$(awk '$2 == "briqyard-init-linux-x86_64" {print $1}' "$WORK/prev.sums")
NEW_INIT=$(awk '$2 == "briqyard-init-linux-x86_64" {print $1}' "$HEAD_DIR/SHA256SUMS-x86_64")
[[ "$OLD_INIT" =~ ^[a-f0-9]{64}$ && "$NEW_INIT" =~ ^[a-f0-9]{64}$ ]] || die "an init digest is missing from a SHA256SUMS"
echo "   init digest: previous ${OLD_INIT:0:12}, head ${NEW_INIT:0:12}"
sudo iptables -P FORWARD ACCEPT 2>/dev/null; sudo systemctl stop docker.service docker.socket 2>/dev/null; sudo iptables -P FORWARD ACCEPT
command -v conntrack >/dev/null || { sudo apt-get update -qq; sudo apt-get install -y -qq conntrack; }
# Its own bootstrap, over HTTPS from the release, every binary checked against its SHA256SUMS.
sudo env BRIQYARD_RELEASE="$REL_URL" BRIQYARD_RUNTIME_CLASSES="$CLASSES" BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
  bash "$WORK/previous/hack/bootstrap-host.sh" || die "the previous release's bootstrap failed"
PREV_VER=$(briqyardd --version | awk '{print $2}')
echo "   installed: $(briqyardd --version)"
sudo systemctl stop briqyardd
sudo env TOKEN=$TOKEN OLD_INIT=$OLD_INIT python3 - <<'PY' || die "configuration"
import os
from pathlib import Path
import yaml
p = Path('/etc/briqyard/config.yaml')
c = yaml.safe_load(p.read_text())
c['token'] = os.environ['TOKEN']
c['backup'] = {'store': 'file:///var/lib/briqyard/backups'}
c['network']['host_ports'] = [9443]
c['ingress'].update(tcp_ports='30000-32767', http='127.0.0.1:8080', advertise='127.0.0.1')
c['registry_mirrors'] = {'docker.io': 'http://127.0.0.1:7440'}
c['capacity'] = {'memory_mb': 12288, 'vcpus': 24}
c.setdefault('conditions', {})['memory_pct'] = 95
init = os.environ['OLD_INIT']
c['templates'] = {'enabled': True, 'init_ready_init_sha256': init, 'sandbox_recipes': [
    {'image': 'docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f',
     'image_config_digest': 'sha256:706db57fb2063f39f69632c5b5c9c439633fda35110e65587c5d85553fd1cc38',
     'init_sha256': init, 'size': {'vcpus': 1, 'memory_mb': 256}, 'volume_gb': 0}]}
p.write_text(yaml.safe_dump(c, sort_keys=False).replace('  host_ports:\n  - 9443\n', '  host_ports: [9443]\n'))
PY
# The previous fleet, from the same release, with the unit and the SSH key the real setup has.
sudo systemctl start ssh
cat > "$WORK/fleet.yaml" <<YAML
listen: 127.0.0.1:7430
token: $TOKEN
tls: off
state_dir: /var/lib/briqyard-fleet
hosts:
  - id: local
    url: http://127.0.0.1:7420
    token: $TOKEN
    region: dev
placement:
  fill_ceiling: 0.85
  down_after_sec: 60
YAML
sudo install -m 0644 "$WORK/fleet.yaml" /etc/briqyard/fleet.yaml
sudo cp "$WORK/previous/hack/briqyard-fleet.service" /etc/systemd/system/briqyard-fleet.service
[ -f /etc/briqyard/fleet_ssh_key ] || sudo ssh-keygen -q -t ed25519 -N "" -C briqyard-fleet -f /etc/briqyard/fleet_ssh_key
sudo install -d -m 0700 /root/.ssh
sudo sh -c 'grep -qxF "$(cat /etc/briqyard/fleet_ssh_key.pub)" /root/.ssh/authorized_keys 2>/dev/null || cat /etc/briqyard/fleet_ssh_key.pub >> /root/.ssh/authorized_keys'
sudo bash "$HARNESS/install-mirror.sh" >/dev/null || die "registry mirror"
sudo systemctl daemon-reload
sudo systemctl enable briqyardd briqyard-fleet >/dev/null 2>&1
sudo systemctl restart briqyardd briqyard-fleet
for _ in $(seq 1 60); do briqyard status >/dev/null 2>&1 && dapi "$FLEET/v1/hosts" | jq -e 'length == 1 and all(.state == "ready")' >/dev/null 2>&1 && break; sleep 1; done
dapi "$FLEET/v1/hosts" | jq -e 'all(.state == "ready")' >/dev/null || die "the previous fleet and host did not become ready"
echo "   fleet: $(briqyard-fleet --version)"
for _ in $(seq 1 60); do [ -n "$(hostf .version)" ] && break; sleep 1; done
echo "   host version: $(hostf .version), installed: $PREV_VER"
check "the host runs the previous release" '[ "$(hostf .version)" = "$PREV_VER" ] && [[ "$PREV_VER" == "${PREV#v}"* ]]'

echo "== state: machines of every kind"
IMG=alpine:3.20
# Volume, sleep never: the shapes a production host holds.
PG=$(briqyard machine run --image postgres:16-alpine --name pg --namespace $NS --memory 512 --volume 2G:/var/lib/postgresql/data -e POSTGRES_PASSWORD=secret --port 5432 --sleep never | jq -r .id) || die pg
WEB=$(briqyard machine run --image python:3.12-alpine --name web --namespace $NS --memory 128 --port 8080 --sleep never -- sh -c 'mkdir -p /www; echo upgrade-ci-page > /www/index.html; exec python3 -m http.server 8080 -d /www' | jq -r .id) || die web
VOL=$(briqyard machine run --image $IMG --name vol --namespace $NS --memory 128 --volume 1G:/data --sleep never -- sleep 86400 | jq -r .id) || die vol
STP=$(briqyard machine run --image $IMG --name stopped --namespace $NS --memory 128 --sleep never -- sleep 86400 | jq -r .id) || die stopped
SUS=$(briqyard machine run --image $IMG --name suspended --namespace $NS --memory 128 --sleep never -- sleep 86400 | jq -r .id) || die suspended
for id in $PG $WEB $VOL $STP $SUS; do wait_running "$id" || die "$id did not run"; done
ready "$PG" || die "postgres did not become ready"
briqyard machine exec "$PG" -- psql -U postgres -c "create table t(x int); insert into t select generate_series(1,100);" >/dev/null || die "pg data"
briqyard machine exec "$VOL" -- sh -c 'echo volume-mark > /data/mark; sync' || die "volume mark"
briqyard machine exec "$SUS" -- sh -c 'echo memory-mark > /dev/shm/mark' || die "memory mark"
briqyard machine stop "$STP" >/dev/null || die "stop"
briqyard machine stop --suspend "$SUS" >/dev/null || die "suspend"
PGADDR=$(briqyard endpoint add "$PG" 5432 | jq -r .address)
WEBADDR=$(briqyard endpoint add "$WEB" 8080 | jq -r .address)
[ -n "$PGADDR" ] && [ -n "$WEBADDR" ] || die "endpoints"
for _ in $(seq 1 60); do curl -fsS -m 3 "http://$WEBADDR/" 2>/dev/null | grep -q upgrade-ci-page && break; sleep 1; done
curl -fsS -m 5 "http://$WEBADDR/" | grep -q upgrade-ci-page || die "the endpoint does not serve"
# A backup of the database, then more rows: the restore must give the earlier ones.
BK=$(briqyard machine backup "$PG" | jq -r .id) || die backup
briqyard machine exec "$PG" -- psql -U postgres -c "insert into t select generate_series(101,150);" >/dev/null || die "pg more data"
# A sealed seed (its builder stays, with its snapshot) and a clone made from it.
seal_machine() { # <name> -> create JSON for a clone of the seed
  jq -n --arg ns "$NS" --arg image docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f --arg name "$1" --arg source "$SEED" --arg snap "$SNAP" --arg gen "$GEN" \
    '{namespace:$ns,name:$name,image:$image,size:{vcpus:1,memory_mb:256},sleep:"never",start:true,cmd:["/bin/sh","-ec","sleep infinity"],sandbox_seed:{machine_id:$source,snapshot:$snap,generation:$gen,request_id:$name}}'
}
SEED=$(jq -n --arg ns "$NS" --arg image docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f \
  '{namespace:$ns,name:"seed-builder",image:$image,size:{vcpus:1,memory_mb:256},sleep:"never",start:true,egress:{mode:"none"},template_build:"sandbox-ready-v1"}' |
  dapi -H 'Content-Type: application/json' -d @- http://127.0.0.1:7420/v1/machines | jq -er .id) || die "seed builder"
dapi -X POST "http://127.0.0.1:7420/v1/machines/$SEED/wait?for=running&timeout=120" >/dev/null || die "seed builder did not run"
SNAPJSON=$(dapi -H 'Content-Type: application/json' -d '{"memory":true,"template":true}' "http://127.0.0.1:7420/v1/machines/$SEED/snapshots") || die "seal"
SNAP=$(echo "$SNAPJSON" | jq -r .id); GEN=$(echo "$SNAPJSON" | jq -r .clone_generation)
[ "$GEN" != null ] || die "the seed was not sealed"
C0=$(seal_machine pre-clone | dapi -H 'Content-Type: application/json' -d @- http://127.0.0.1:7420/v1/machines | jq -er .id) || die "a clone of the seed, before the upgrade"
dapi -X POST "http://127.0.0.1:7420/v1/machines/$C0/wait?for=running&timeout=120" >/dev/null || die "the clone did not run"
check "state: a seed's clone runs on $PREV" '[ "$(briqyard machine exec "$C0" -- echo sealed)" = sealed ]'
briqyard machine rm "$C0" >/dev/null

echo "== history: machines made and destroyed, VMMs killed, idle cgroups left"
for i in $(seq 1 20); do
  h=$(briqyard machine run --image $IMG --name "hist$i" --namespace $NS --memory 128 -- sleep 3600 | jq -r .id) && wait_running "$h" && briqyard machine rm "$h" >/dev/null
done
for i in 1 2 3 4 5; do
  k=$(briqyard machine run --image $IMG --name "killed$i" --namespace $NS --memory 128 -- sleep 3600 | jq -r .id) || die killed
  wait_running "$k" || die "killed$i did not run"
  for p in $(sudo cat "$(cgdir "$k")/cgroup.procs"); do sudo kill -9 "$p"; done
  # Down before the restart policy brings it back (10 s): the killed VMM stays behind it.
  briqyard machine stop "$k" >/dev/null 2>&1
  for _ in $(seq 1 30); do [ "$(briqyard machine get "$k" | jq -r .state)" = stopped ] && break; sleep 1; done
  [ $i -le 2 ] && briqyard machine rm "$k" >/dev/null
done
sudo sh -c "cd $PARENT && awk 'BEGIN{for(i=0;i<$LEAVES;i++)printf \"m-5ca1%08x\\n\", i}' | xargs mkdir"
check "state: $LEAVES idle cgroups beside the machines' own" '[ "$(made)" = "$LEAVES" ]'
echo "   cgroup leaves before the upgrade: $(leaves)"

RUNNING="$PG $WEB $VOL $SEED"
: > "$WORK/before"
for id in $RUNNING; do
  v=$(vmm "$id"); [ -n "$v" ] || die "no VMM found in the cgroup of $id"
  echo "$id $v" >> "$WORK/before"
done
sed 's/^/   VMM before: /' "$WORK/before"
for id in $PG $WEB $VOL; do briqyard machine exec "$id" -- true >/dev/null 2>&1 || die "$id does not answer before the upgrade"; done

echo "== upgrade in place to the head, through the fleet (ADR 0027)"
# Probes: the web endpoint and the daemon's API, every 50 ms, from before the upgrade to after it.
probe() { # <name> <curl args...>: lines of "<epoch seconds> ok|fail"
  local name=$1; shift
  ( while :; do
      if curl -fsS -m 2 -o /dev/null "$@" 2>/dev/null; then r=ok; else r=fail; fi
      echo "$(date +%s.%N) $r"; sleep 0.05
    done ) > "$WORK/$name.probe" &
  PROBES+=($!)
}
probe endpoint "http://$WEBADDR/"
probe api -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7420/v1/status
sleep 5
BEFORE_START=$(hostf .started.at)
OLD_VMM=$(hostf .vmm_version)
fc_sha() { sudo python3 -c 'import hashlib, yaml; print(hashlib.sha256(open(yaml.safe_load(open("/etc/briqyard/config.yaml"))["firecracker"], "rb").read()).hexdigest())'; }
OLD_FC=$(fc_sha) || die "the Firecracker digest before the upgrade"
# The CPU template a machine was last booted with, from its record.
cpu_template() { sudo python3 -c 'import json, sys; print(json.load(open("/var/lib/briqyard/state/machines/" + sys.argv[1] + ".json"))["boot_identity"]["cpu_config"])' "$1"; }
OLD_CPU=$(cpu_template "$SUS") || die "the CPU template before the upgrade"
SINCE=$(date '+%Y-%m-%d %H:%M:%S')
# The fleet first, then the host (docs/OPERATIONS.md#upgrade).
mkdir -p native-logs
sudo python3 "$HARNESS/native-mixed-contract.py" --capture > "$WORK/mixed-source.json" || die "source identity capture"
sudo install -m 0755 "$HEAD_DIR/briqyard-fleet-linux-x86_64" /usr/local/bin/briqyard-fleet
sudo install -m 0755 "$HEAD_DIR/briqyard-linux-x86_64" /usr/local/bin/briqyard
sudo systemctl restart briqyard-fleet
for _ in $(seq 1 60); do dapi "$FLEET/v1/hosts" 2>/dev/null | jq -e 'length == 1 and all(.state == "ready")' >/dev/null && break; sleep 1; done
dapi "$FLEET/v1/hosts" | jq -e 'all(.state == "ready")' >/dev/null || die "the head fleet did not see the host ready"
sudo python3 "$HARNESS/native-mixed-contract.py" --capture > "$WORK/mixed-head.json" || die "mixed identity capture"
python3 "$HARNESS/native-mixed-contract.py" "$NS" "$SEED" "$SNAP" \
  "$WORK/mixed-source.json" "$WORK/mixed-head.json" native-logs/mixed-contract.json \
  "$PREV" "$HEAD_DIR" "$WORK/prev.sums" "$GEN" || die "mixed fleet contract failed"
bash "$HARNESS/native-mixed-two-host.sh" "$PREV" "$WORK/previous" "$HEAD_DIR" "$WORK/prev.sums" || die "two-host mixed fleet contract failed"
R=/var/lib/briqyard-fleet/release
sudo rm -rf $R && sudo mkdir -p $R && sudo cp "$HEAD_DIR"/* $R/
HEAD_VER=$(briqyard --version | awk '{print $2}')
# The host bootstrap retains the previous daemon/configuration after the fleet-first step.
sudo find /etc/briqyard -maxdepth 1 -type d -name 'rollback.*' | sort > "$WORK/rollback-before"
root_disk() { sudo python3 -c 'import sys, yaml; print(yaml.safe_load(open(sys.argv[1])).get("root_disk_gb", 8))' /etc/briqyard/config.yaml; }
OLD_ROOT=$(root_disk) || die "root size before the upgrade"
t0=$SECONDS
out=$(fleet host upgrade local --release "file://$R" 2>&1); urc=$?
UPGRADE_SECONDS=$((SECONDS - t0))
echo "$out" | sed 's/^/       /'
echo "   host upgrade took ${UPGRADE_SECONDS} s (rc $urc)"
sleep 10
echo '--- the daemon journal through the upgrade (requests left out)'
sudo journalctl -u briqyardd --since "$SINCE" --no-pager -o cat | grep -v '"message":"request"\|Got notification' | cut -c1-330 | head -150
echo '---'
for p in "${PROBES[@]}"; do kill "$p" 2>/dev/null; done; PROBES=()
sleep 1

# The longest silence of a probe and its failures, from its log; seconds with milliseconds.
gap() { awk '$2 == "ok" { if (last && $1 - last > g) g = $1 - last; last = $1 } END { printf "%.2f", g }' "$WORK/$1.probe"; }
fails() { grep -c ' fail$' "$WORK/$1.probe"; }
total() { wc -l < "$WORK/$1.probe"; }
API_GAP=$(gap api); EP_GAP=$(gap endpoint)
echo "   API: longest silence ${API_GAP} s, $(fails api) failed of $(total api) polls"
echo "   endpoint: longest gap ${EP_GAP} s, $(fails endpoint) failed of $(total endpoint) polls"
{
  echo "upgrade ${PREV} -> ${HEAD_VER}: host upgrade ${UPGRADE_SECONDS} s; API down ${API_GAP} s ($(fails api) failed polls); endpoint gap ${EP_GAP} s ($(fails endpoint) failed polls)"
} >> "${GITHUB_STEP_SUMMARY:-/dev/null}"

echo "== after the upgrade"
check "the upgrade reported success" '[ "$urc" = 0 ] && echo "$out" | grep -q "local: upgraded to $HEAD_VER"'
check "the host is ready on the head, a new daemon start" '[ "$(hostf .state)" = ready ] && [ "$(hostf .version)" = "$HEAD_VER" ] && [ "$(hostf .started.at)" != "$BEFORE_START" ]'
check "nothing stopped, every running machine adopted" '[ "$(hostf .started.stopped)" = 0 ] && [ "$(hostf .started.adopted)" -ge 4 ]'
check "memory_protection is clear" 'briqyard status | jq -e "all(.conditions[] | select(.type == \"memory_protection\"); .status == false)" >/dev/null'
check "no condition says recovery_unresolved" '! briqyard status | grep -q recovery_unresolved'
# ADR 0172: the upgrade rewrote every init digest the old init was bound to (the harness gave both
# recipes and init-ready the previous release's init), so the head's daemon still offers the profiles.
# A source whose init differs from the head's makes this a migration; the same init, a no-op.
bound() { sudo python3 -c 'import sys, yaml; t = yaml.safe_load(open("/etc/briqyard/config.yaml"))["templates"]; print(t["init_ready_init_sha256"], *[r["init_sha256"] for r in t["sandbox_recipes"]])' ; }
check "every init digest of the configuration is the head's init (previous ${OLD_INIT:0:12}, head ${NEW_INIT:0:12})" '[ "$(bound)" = "$NEW_INIT $NEW_INIT" ]'
profiles=0; for _ in $(seq 1 60); do [ "$(hostf '[.named_memory_profiles[] | select(. == "init-ready-v1" or . == "sandbox-ready-v1")] | length')" = 2 ] && profiles=1 && break; sleep 1; done
check "init-ready-v1 and sandbox-ready-v1 are still offered by the host" '[ "$profiles" = 1 ]'
echo "   status: $(briqyard status | jq -c '[.conditions[] | select(.status) | .type]')"
check "the API was silent at most ${API_DOWN_MAX} s" 'awk -v g="$API_GAP" -v m="$API_DOWN_MAX" "BEGIN{exit !(g <= m)}"'
check "the endpoint served throughout, no gap over ${GAP_MAX} s" 'awk -v g="$EP_GAP" -v m="$GAP_MAX" "BEGIN{exit !(g <= m && g > 0)}"'
for id in $RUNNING; do
  was=$(awk -v i="$id" '$1 == i {print $2}' "$WORK/before")
  check "the VMM of $id is the same process (pid:start $was)" '[ "$(vmm "$id")" = "$was" ] && [ "$(briqyard machine get "$id" | jq -r .state)" = running ]'
done
# A boot by the daemon from before the views is in the app view, one after it in the runtime view (ADR 0115).
boots() { { briqyard machine logs "$1" --limit 1000; briqyard machine logs "$1" --limit 1000 --view runtime; } | grep -c "\[briqyard\] started"; }
check "never booted again" '[ "$(boots "$PG")" = 1 ] && [ "$(boots "$WEB")" = 1 ] && [ "$(boots "$VOL")" = 1 ]'
check "data: postgres has its rows" '[ "$(briqyard machine exec "$PG" -- psql -U postgres -tAc "select sum(x) from t")" = 11325 ]'
check "data: through the postgres endpoint" '[ "$(PGPASSWORD=secret psql -h ${PGADDR%:*} -p ${PGADDR#*:} -U postgres -tAc "select count(*) from t")" = 150 ]'
check "data: the volume's file" '[ "$(briqyard machine exec "$VOL" -- cat /data/mark)" = volume-mark ]'
check "data: the web machine serves its page through its endpoint" '[ "$(curl -fsS -m 5 "http://$WEBADDR/")" = upgrade-ci-page ]'
check "the stopped machine stays stopped" '[ "$(briqyard machine get "$STP" | jq -r .state)" = stopped ]'
briqyard machine start "$STP" >/dev/null 2>&1
check "the stopped machine starts and answers" 'wait_running "$STP" && [ "$(briqyard machine exec "$STP" -- echo up)" = up ]'
check "the suspended machine stays suspended" '[ "$(briqyard machine get "$SUS" | jq -r .suspended)" = true ]'
briqyard machine start "$SUS" >/dev/null 2>&1
# A memory snapshot is tied to the boot identity of the daemon that took it: the Firecracker's
# version and binary, the host kernel, the kernel image (ADR 0027, ADR 0087). A release with another
# Firecracker boots a suspended machine cold, on its disks, and refuses a sealed seed. One with
# another CPU template only resumes the machine, which keeps its template, and refuses the seed
# (ADR 0206).
NEW_VMM=$(hostf .vmm_version)
NEW_FC=$(fc_sha) || die "the Firecracker digest after the upgrade"
NEW_CPU=$(cpu_template "$STP") || die "the CPU template after the upgrade"
echo "   vmm: previous $OLD_VMM ${OLD_FC:0:12}, head $NEW_VMM ${NEW_FC:0:12}; CPU template: previous ${OLD_CPU:0:12}, head ${NEW_CPU:0:12}"
events_of() { local out; out=$(briqyard events --machine "$SUS") || return 1; grep -c -- "$1" <<<"$out" || true; }
resumes() { local out; out=$(briqyard events --machine "$SUS") || return 1; awk '$4 == "resumed"' <<<"$out" | wc -l; }
refused_loads() { events_of 'its memory snapshot was taken under\|boot identity is incompatible'; }
attempted_loads() { events_of 'resuming from its memory snapshot'; }
if [ "$OLD_FC" = "$NEW_FC" ] && [ "$OLD_VMM" = "$NEW_VMM" ]; then
  check "the suspended machine resumes with its memory" 'wait_running "$SUS" && [ "$(briqyard machine exec "$SUS" -- cat /dev/shm/mark)" = memory-mark ] && [ "$(resumes)" = 1 ]'
  check "the resumed machine keeps the CPU template it booted with" '[ "$(cpu_template "$SUS")" = "$OLD_CPU" ]'
else
  check "the suspended machine boots cold under the new Firecracker: the load is refused before it is attempted, never resumed" 'wait_running "$SUS" && [ "$(briqyard machine exec "$SUS" -- sh -c "test -e /dev/shm/mark && echo kept || echo gone")" = gone ] && [ "$(resumes)" = 0 ] && [ "$(attempted_loads)" = 0 ] && [ "$(refused_loads)" -ge 1 ]'
fi

# ADR 0101: a seed is bound to the init's digest and to the host's root size (ADR 0155: the
# upgrade lifts an 8 GB root to 20) and, as a memory snapshot, to the Firecracker that took it
# and the CPU template it booted with (ADR 0087). All unchanged: the clone is accepted. Any changed: the clone is refused, with a client error that says so, never a 5xx.
NEW_ROOT=$(root_disk) || die "root size after the upgrade"
echo "   init digest previous ${OLD_INIT:0:12}, head ${NEW_INIT:0:12}; root ${OLD_ROOT} GB, head ${NEW_ROOT} GB"
code=$(seal_machine post-clone | curl -sS -o "$WORK/clone.out" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @- http://127.0.0.1:7420/v1/machines)
if [ "$OLD_INIT" = "$NEW_INIT" ] && [ "$OLD_ROOT" = "$NEW_ROOT" ] && [ "$OLD_FC" = "$NEW_FC" ] && [ "$OLD_VMM" = "$NEW_VMM" ] && [ "$OLD_CPU" = "$NEW_CPU" ]; then
  check "seed: the init, the root size, the Firecracker and the CPU template are unchanged, so the clone is accepted" '[ "$code" = 200 ] || [ "$code" = 201 ]'
  [ -z "$(jq -r '.id // empty' "$WORK/clone.out" 2>/dev/null)" ] || briqyard machine rm "$(jq -r .id "$WORK/clone.out")" >/dev/null 2>&1
else
  check "seed: the init, the root size, the Firecracker or the CPU template changed, so the clone is refused (HTTP $code) by a client error" '[ "$code" -ge 400 ] && [ "$code" -lt 500 ]'
  if [ "$OLD_INIT" = "$NEW_INIT" ] && [ "$OLD_ROOT" = "$NEW_ROOT" ]; then
    check "seed: only the Firecracker or the CPU template changed, so the refusal is the boot identity's" 'grep -q "boot identity is incompatible" "$WORK/clone.out"'
  fi
  echo "       refusal: $(head -c 300 "$WORK/clone.out")"
fi

BR=$(briqyard machine restore --from "$PG" --backup "$BK" --namespace $NS --name restored-after | jq -r .id)
check "a backup from before the upgrade restores, with the earlier rows" '[ -n "$BR" ] && ready "$BR" && [ "$(briqyard machine exec "$BR" -- psql -U postgres -tAc "select count(*) from t")" = 100 ]'
NEW=$(briqyard machine run --image $IMG --name after --namespace $NS --memory 128 -- sleep 3600 | jq -r .id)
check "a new create runs" '[ -n "$NEW" ] && wait_running "$NEW" && [ "$(briqyard machine exec "$NEW" -- echo made)" = made ]'
a=0; for _ in $(seq 1 120); do [ "$(made)" = 0 ] && a=1 && break; sleep 1; done
check "the idle cgroups were retired" '[ "$a" = 1 ]'
echo "   cgroup leaves after: $(leaves)"
check "a second backup works on the head" '[ -n "$(briqyard machine backup "$PG" | jq -r .id)" ]'

echo "== named clone contracts through the target fleet and daemon"
# This qualification has its own configuration and two explicit handovers. It is
# outside the measured upgrade interval and restores the target configuration
# before the existing rollback test. No runtime binary is rebuilt or replaced.
native_clone_contract() (
  set -e
  contract_handover() {
    local prior current
    prior=$(sudo systemctl show -p MainPID --value briqyardd) || return 1
    [[ "$prior" =~ ^[1-9][0-9]*$ ]] || return 1
    sudo systemctl kill --kill-whom=main --signal=SIGUSR2 briqyardd || return 1
    for _ in $(seq 1 120); do
      current=$(sudo systemctl show -p MainPID --value briqyardd) || return 1
      if [[ "$current" =~ ^[1-9][0-9]*$ ]] && [ "$current" != "$prior" ] &&
         curl -fsS --max-time 2 -H "Authorization: Bearer $TOKEN" \
           "http://127.0.0.1:7420/v1/machines?namespace=$NS" >/dev/null; then
        return 0
      fi
      sleep 1
    done
    return 1
  }
  sudo cp /etc/briqyard/config.yaml "$WORK/contract-config.yaml"
  restore_contract_config() {
    local rc=$?
    trap - EXIT
    sudo cp "$WORK/contract-config.yaml" /etc/briqyard/config.yaml || rc=1
    contract_handover || rc=1
    exit "$rc"
  }
  trap restore_contract_config EXIT
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
  sudo python3 - "$NEW_INIT" <<'PY'
import sys
from pathlib import Path
import yaml
p = Path('/etc/briqyard/config.yaml')
c = yaml.safe_load(p.read_text())
c['templates']['init_ready_init_sha256'] = sys.argv[1]
c['templates']['service_ready'] = True
p.write_text(yaml.safe_dump(c, sort_keys=False))
PY
  contract_handover
  timeout 90 bash -c 'until curl -fsS -H "Authorization: Bearer $BRIQYARD_TOKEN" http://127.0.0.1:7430/v1/hosts | jq -e '\''length == 1 and all(.state == "ready" and ((.named_memory_profiles | index("init-ready-v1")) != null) and ((.named_memory_profiles | index("service-ready-v1")) != null))'\'' >/dev/null; do sleep 1; done'
  python3 "$HARNESS/native-clone-contract.py" "$NS" "$SEED" "$SNAP"
)
native_clone_contract
contract_rc=$?
[ "$contract_rc" = 0 ] || die "target named clone contract failed"
for id in $RUNNING; do
  was=$(awk -v i="$id" '$1 == i {print $2}' "$WORK/before")
  check "contract handovers preserve the VMM of $id" '[ "$(vmm "$id")" = "$was" ]'
done

echo "== rollback through the current bootstrap, with the retained set"
[ "$urc" = 0 ] && [ "$fail" = 0 ] || die "forward qualification failed; no rollback attempted"
sudo find /etc/briqyard -maxdepth 1 -type d -name 'rollback.*' | sort > "$WORK/rollback-after"
comm -13 "$WORK/rollback-before" "$WORK/rollback-after" > "$WORK/rollback-new"
[ "$(wc -l < "$WORK/rollback-new")" -eq 1 ] || die "expected one retained rollback set"
RETAINED=$(cat "$WORK/rollback-new")
sudo sh -c 'cd "$1" && sha256sum -c --quiet SHA256SUMS' sh "$RETAINED" || die "retained rollback checksum"
# Keep the actual retained CLI/fleet (already upgraded before the host) beside the old daemon.
ROLLBACK_RELEASE=$WORK/rollback-release
mkdir "$ROLLBACK_RELEASE" || die "rollback release directory"
for b in briqyardd briqyard briqyard-fleet; do
  sudo cp "$RETAINED/$b" "$ROLLBACK_RELEASE/$b-linux-x86_64" || die "retained $b"
done
sudo python3 - "$RETAINED/config.yaml" "$ROLLBACK_RELEASE" "$WORK/prior-runtime.sums" <<'PY' || die "retained runtime inputs"
import hashlib, shutil, sys
from pathlib import Path
import yaml
config = yaml.safe_load(Path(sys.argv[1]).read_text())
with Path(sys.argv[3]).open('w') as sums:
    for key in ('firecracker', 'jailer', 'kernel', 'init'):
        path = Path(config[key])
        sums.write(hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + str(path) + '\n')
shutil.copyfile(config['init'], Path(sys.argv[2]) / 'briqyard-init-linux-x86_64')
PY
curl -fsSL "$REL_URL/firecracker-checked-linux-x86_64.tar.gz" -o "$ROLLBACK_RELEASE/firecracker-checked-linux-x86_64.tar.gz" || die "previous checked bundle"
ROLLBACK_ASSETS=(briqyardd-linux-x86_64 briqyard-init-linux-x86_64 firecracker-checked-linux-x86_64.tar.gz)
if [ "$NATIVE_UPGRADE_NESTED" = 1 ]; then
  for asset in nested-vmlinux-x86_64 nested-modules-x86_64.ext4 nested-versions-x86_64.json; do
    curl -fsSL "$REL_URL/$asset" -o "$ROLLBACK_RELEASE/$asset" || die "previous nested asset: $asset"
    ROLLBACK_ASSETS+=("$asset")
  done
fi
for asset in "${ROLLBACK_ASSETS[@]}"; do
  sha=$(awk -v f="$asset" '$2 == f {print $1}' "$WORK/prev.sums")
  [[ "$sha" =~ ^[a-f0-9]{64}$ ]] && echo "$sha  $ROLLBACK_RELEASE/$asset" | sudo sha256sum -c --quiet - || die "rollback asset differs from previous release: $asset"
done
(cd "$ROLLBACK_RELEASE" && sha256sum -- * > SHA256SUMS-x86_64) || die "rollback release checksums"
# Current bootstrap stages the prior kernel by digest too; no old runtime input is overwritten.
PRIOR_KERNEL=$(sudo python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["kernel"])' "$RETAINED/config.yaml")
PRIOR_KERNEL_SHA=$(sudo sha256sum "$PRIOR_KERNEL" | awk '{print $1}')
sudo cp /etc/briqyard/config.yaml "$WORK/head-config.yaml" || die "head configuration capture"
# Every bootstrap run applies the disk defaults (ADR 0155), so the retained configuration is compared as that run leaves it.
sudo cp "$RETAINED/config.yaml" "$WORK/retained-config.yaml" || die "retained configuration copy"
sudo bash -c 'source <(sed -n "/^runtime_disk_defaults() {/,/^}\$/p" "$1") && runtime_disk_defaults "$2"' bash "$HARNESS/bootstrap-host.sh" "$WORK/retained-config.yaml" || die "retained configuration with the disk defaults"
# The destination is runner-owned; only the executable reads require root.
# shellcheck disable=SC2024
sudo sha256sum /usr/local/bin/briqyard{,d,-fleet} > "$WORK/head-binaries.sums" || die "head binary capture"
# Read by the checks evaluated below.
# shellcheck disable=SC2034
HEAD_PID=$(systemctl show -p MainPID --value briqyardd)
probe rollback-endpoint "http://$WEBADDR/"
probe rollback-api -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7420/v1/status
timeout 900 sudo env BRIQYARD_RELEASE="file://$ROLLBACK_RELEASE" BRIQYARD_RUNTIME_CLASSES="$CLASSES" BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
  KERNEL_URL="file://$PRIOR_KERNEL" KERNEL_SHA256="$PRIOR_KERNEL_SHA" \
  bash "$HARNESS/bootstrap-host.sh" > "$WORK/rollback.log" 2>&1
rrc=$?
if [ "$rrc" = 0 ]; then
  for _ in $(seq 1 90); do briqyard status >/dev/null 2>&1 && break; sleep 1; done
  check "rollback installs the retained daemon" '[ "$(daemon_version)" = "$PREV_VER" ]'
  check "rollback hands over to a new daemon" '[ "$(systemctl show -p MainPID --value briqyardd)" != "$HEAD_PID" ]'
  # Paths may be canonicalized to immutable files; all other settings and input bytes must match, and the rollback adds nothing beyond the installer's disk defaults.
  check "rollback restores the retained configuration, with the installer's disk defaults applied, and runtime identity" 'sudo python3 - "$WORK/retained-config.yaml" /etc/briqyard/config.yaml <<'\''PY'\''
import hashlib, sys
from pathlib import Path
import yaml
old, new = [yaml.safe_load(Path(p).read_text()) for p in sys.argv[1:]]
for key in ("firecracker", "jailer", "kernel", "init"):
    assert hashlib.sha256(Path(old.pop(key)).read_bytes()).digest() == hashlib.sha256(Path(new.pop(key)).read_bytes()).digest(), key
assert old == new
PY'
elif [ "$rrc" != 124 ] && grep -qF 'assignment state requires a compatible daemon: nothing activated' "$WORK/rollback.log"; then
  check "incompatible rollback leaves the serving daemon unchanged" '[ "$(systemctl show -p MainPID --value briqyardd)" = "$HEAD_PID" ] && [ "$(daemon_version)" = "$HEAD_VER" ]'
  check "incompatible rollback leaves binaries and configuration unchanged" 'sudo sha256sum -c --quiet "$WORK/head-binaries.sums" && sudo cmp -s "$WORK/head-config.yaml" /etc/briqyard/config.yaml'
else
  die "rollback neither succeeded nor refused incompatibility before activation (rc $rrc)"
fi
for id in $RUNNING; do
  was=$(awk -v i="$id" '$1 == i {print $2}' "$WORK/before")
  check "rollback preserves VMM process for $id" '[ "$(vmm "$id")" = "$was" ] && [ "$(briqyard machine get "$id" | jq -r .state)" = running ]'
done
check "rollback preserves postgres rows and volume data" '[ "$(briqyard machine exec "$PG" -- psql -U postgres -tAc "select sum(x) from t")" = 11325 ] && [ "$(briqyard machine exec "$VOL" -- cat /data/mark)" = volume-mark ]'
check "rollback preserves the serving endpoint" '[ "$(curl -fsS -m 5 "http://$WEBADDR/")" = upgrade-ci-page ]'
check "rollback preserves prior immutable runtime files" 'sudo sha256sum -c --quiet "$WORK/prior-runtime.sums"'
if [ "$rrc" = 0 ]; then
  timeout 900 sudo env BRIQYARD_RELEASE="file://$HEAD_DIR" BRIQYARD_RUNTIME_CLASSES="$CLASSES" BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
    bash "$HARNESS/bootstrap-host.sh" > "$WORK/return-to-head.log" 2>&1 || die "return to head after supported rollback"
  for _ in $(seq 1 90); do briqyard status >/dev/null 2>&1 && break; sleep 1; done
  check "the candidate serves again after rollback" '[ "$(daemon_version)" = "$HEAD_VER" ] && briqyard status >/dev/null && sudo sha256sum -c --quiet "$WORK/head-binaries.sums"'
  check "rolling forward again leaves the configuration byte-identical" 'sudo cmp -s "$WORK/head-config.yaml" /etc/briqyard/config.yaml'
  for id in $RUNNING; do
    was=$(awk -v i="$id" '$1 == i {print $2}' "$WORK/before")
    check "return to candidate preserves VMM process for $id" '[ "$(vmm "$id")" = "$was" ] && [ "$(briqyard machine get "$id" | jq -r .state)" = running ]'
  done
  check "return to candidate preserves postgres rows and volume data" '[ "$(briqyard machine exec "$PG" -- psql -U postgres -tAc "select sum(x) from t")" = 11325 ] && [ "$(briqyard machine exec "$VOL" -- cat /data/mark)" = volume-mark ]'
fi
check "the candidate advertises the stopped-move rollback reader" '[ "$(timeout 5 briqyardd stopped-move-rollback-capability)" = stopped-move-rollback-v1 ]'
[ "$fail" = 0 ] || die "candidate not qualified for the retained stopped-move probe"
old_reader=$(timeout 5 "$ROLLBACK_RELEASE/briqyardd-linux-x86_64" stopped-move-rollback-capability 2>/dev/null)
old_reader_rc=$?
if [ "$old_reader_rc" = 0 ] && [ "$old_reader" = stopped-move-rollback-v1 ]; then
  echo "result: retained daemon already reads stopped-move state; pre-reader refusal not tested"
  echo "::notice title=Stopped move retained reader::Previous artifact already compatible; refusal not tested"
elif [ "$old_reader_rc" = 2 ] && [ -z "$old_reader" ]; then
  MOVE_PROBE_MARKER=$(sudo python3 -c 'from pathlib import Path; import yaml; data = yaml.safe_load(Path("/etc/briqyard/config.yaml").read_text()).get("data_dir", "/var/lib/briqyard"); print(Path(data) / "state/meta/required-stopped-move-reader")') || die "stopped-move probe state root"
  MOVE_PROBE_FILE=$(sudo mktemp "${MOVE_PROBE_MARKER%/*}/.native-stopped-move.XXXXXX") || die "stopped-move probe file"
  printf 'stopped-move-rollback-v1\n' | sudo tee "$MOVE_PROBE_FILE" >/dev/null || die "stopped-move probe bytes"
  sudo ln -T -- "$MOVE_PROBE_FILE" "$MOVE_PROBE_MARKER" || die "stopped-move floor already present"
  sudo sync "$MOVE_PROBE_MARKER" "${MOVE_PROBE_MARKER%/*}" || die "sync stopped-move probe"
  reader_pid=$(systemctl show -p MainPID --value briqyardd)
  if timeout 900 sudo env BRIQYARD_RELEASE="file://$ROLLBACK_RELEASE" BRIQYARD_RUNTIME_CLASSES="$CLASSES" BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
    KERNEL_URL="file://$PRIOR_KERNEL" KERNEL_SHA256="$PRIOR_KERNEL_SHA" \
    bash "$HARNESS/bootstrap-host.sh" > "$WORK/stopped-move-rollback.log" 2>&1; then
    die "pre-reader rollback unexpectedly installed"
  else
    refusal_rc=$?
  fi
  [ "$refusal_rc" != 124 ] && grep -qFx 'stopped move reader probe refused replacement' "$WORK/stopped-move-rollback.log" || die "rollback did not reach the stopped-move reader refusal"
  if [ "$(systemctl show -p MainPID --value briqyardd)" = "$reader_pid" ] \
    && sudo sha256sum -c --quiet "$WORK/head-binaries.sums" \
    && sudo cmp -s "$WORK/head-config.yaml" /etc/briqyard/config.yaml; then
    ok "the stopped-move reader refuses the pre-reader retained daemon before activation"
  else
    bad "the stopped-move reader refuses the pre-reader retained daemon before activation"
  fi
  check "the refused rollback keeps the unrelated endpoint serving" '[ "$(curl -fsS -m 5 "http://$WEBADDR/")" = upgrade-ci-page ]'
  cleanup_move_probe || die "remove the test-owned stopped-move floor"
  if [ "$fail" = 0 ]; then
    echo "result: pre-reader retained rollback refused with the candidate and unrelated endpoint unchanged"
    echo "::notice title=Stopped move retained reader::Refusal verified; running candidate and unrelated endpoint unchanged"
  fi
else
  die "could not classify the retained stopped-move reader"
fi
sleep 1
for p in "${PROBES[@]}"; do kill "$p" 2>/dev/null; done; PROBES=()
check "rollback API silence stays within the upgrade bound" 'awk -v g="$(gap rollback-api)" -v m="$API_DOWN_MAX" "BEGIN{exit !(g <= m)}"'
check "rollback endpoint silence stays within the upgrade bound" 'awk -v g="$(gap rollback-endpoint)" -v m="$GAP_MAX" "BEGIN{exit !(g <= m)}"'

[ "$fail" = 0 ] || die "continuity qualification failed; authority fixture not started"
for id in $(briqyard machine ls --namespace $NS | awk 'NR>1{print $1}'); do
  briqyard machine rm "$id" >/dev/null || die "upgrade workload cleanup"
done
briqyard namespace rm $NS >/dev/null || die "upgrade namespace cleanup"

if BRIQYARD_NATIVE_STOPPED_MOVE_READER=native-ci-upgrade bash "$HARNESS/native-stopped-move-reader.sh" "$HEAD_DIR" "$CLASSES"; then
  echo "result: stopped-move startup fence, backing and ordinary workload verified"
  echo "::notice title=Stopped move native reader::Startup fence, backing and ordinary workload verified"
  echo "::notice title=Stopped move private receipts::Private abort, restart and reuse verified"
  echo "::notice title=Stopped move held listener::Exact PID 1 socket retained and non-serving; stale socket released"
  echo "::notice title=Stopped move compatible fallback::Compatible upgrade and automatic fallback retained TCP, HTTP and subnet reservations; ordinary workload served"
else
  echo "::error title=Stopped move native reader::Disposable reader fixture failed"
  die "stopped-move startup reader qualification"
fi

# Exact candidate seals must run before the authority fixture restores source assets.
if [ "$SEALED_SIBLINGS" = 1 ]; then
  echo "== sealed siblings on unchanged candidate artifacts"
  # Check the actual installed init path too: bootstrap keeps runtime inputs immutable.
  # Only the input reads need root; the checksum receipt is runner-owned.
  # shellcheck disable=SC2024
  sudo python3 - "$HEAD_DIR" <<'PY' > "$RUNNER_TEMP/seal-candidate.sums" || die "sealed siblings candidate bindings"
import hashlib, sys
from pathlib import Path
import yaml
sums = dict(line.split()[::-1] for line in (Path(sys.argv[1]) / 'SHA256SUMS-x86_64').read_text().splitlines())
config = yaml.safe_load(Path('/etc/briqyard/config.yaml').read_text())
paths = {name: Path('/usr/local/bin') / name for name in ('briqyardd', 'briqyard', 'briqyard-fleet')}
paths['briqyard-init'] = Path(config['init'])
for name, path in paths.items():
    digest = sums[name + '-linux-x86_64']
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, name
    print(digest + '  ' + str(path))
PY
  sudo cp /etc/briqyard/config.yaml "$RUNNER_TEMP/seals-config.before" || die "sealed siblings configuration capture"
  set -o pipefail
  seals_rc=0
  BRIQYARD_TOKEN=upgrade-ci-token BRIQYARD_TEST_SEALS_ONLY=1 bash "$HARNESS/e2e.sh" 2>&1 | tee native-logs/seals.log || seals_rc=$?
  sudo cmp -s "$RUNNER_TEMP/seals-config.before" /etc/briqyard/config.yaml || die "sealed siblings configuration changed"
  sudo sha256sum -c --quiet "$RUNNER_TEMP/seal-candidate.sums" || die "sealed siblings candidate changed"
  BRIQYARD_TOKEN=upgrade-ci-token briqyard status >/dev/null || die "sealed siblings daemon unavailable"
  [ "$seals_rc" = 0 ] || die "sealed siblings qualification"
fi

# This fixture retains execution-protection receipts. Every later daemon start must
# drain their command lifetime, even after the fixture deadlines expire. Run it only
# after all clean-upgrade continuity checks and workload cleanup. Never erase its state.
echo "== standalone candidate authority against the published source daemon"
# Reactivate verified source assets after measurements; a refusal is missing coverage,
# never permission to use the candidate daemon or skip the authority contract.
source_start=$SECONDS
timeout 900 sudo env BRIQYARD_RELEASE="file://$ROLLBACK_RELEASE" BRIQYARD_RUNTIME_CLASSES="$CLASSES" BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
  KERNEL_URL="file://$PRIOR_KERNEL" KERNEL_SHA256="$PRIOR_KERNEL_SHA" \
  bash "$HARNESS/bootstrap-host.sh" > "$WORK/authority-source.log" 2>&1 || die "mixed authority source reactivation"
[ "$(daemon_version)" = "$PREV_VER" ] || die "mixed authority source version"
source_seconds=$((SECONDS-source_start))
authority_start=$SECONDS
mkdir -p native-logs
SCOPED_DRIVER=${CARGO_TARGET_DIR:-$PWD/target}/release/scoped-execution-native
# Safe JSON projections are deliberately runner-owned.
# shellcheck disable=SC2024
sudo python3 "$HARNESS/native-mixed-authority.py" before "$WORK/prev.sums" "$HEAD_DIR" "$SCOPED_DRIVER" "$PWD" > "$WORK/authority-before.json" || die "mixed authority inputs"
install -m 0755 "$HEAD_DIR/briqyard-fleet-linux-x86_64" "$WORK/candidate-authority" || die "mixed authority executable"
if ! CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}" bash "$HARNESS/scoped-execution-native.sh" standalone \
    "$WORK/candidate-authority" "$WORK/authority-before.json" "$WORK/authority-exercised.json" \
    > "$WORK/authority-output" 2>&1; then
  python3 "$HARNESS/native-mixed-authority.py" failure "$WORK/authority-output" \
    > native-logs/mixed-authority-failure.json || die "mixed authority diagnostics unavailable"
  die "mixed authority fixture failed (no mutation replay)"
fi
# shellcheck disable=SC2024
sudo python3 "$HARNESS/native-mixed-authority.py" after "$WORK/authority-before.json" "$WORK/authority-exercised.json" \
  > native-logs/mixed-authority-contract.json || die "mixed authority restoration"

python3 - "$source_seconds" "$((SECONDS-authority_start))" <<'PYTIMING' > native-logs/mixed-authority-timings.json || die "mixed authority timings"
import json,sys
values=[int(v) for v in sys.argv[1:]]
if any(v < 0 or v > 3600 for v in values): raise SystemExit(1)
print(json.dumps({'schema':1,'sourceReactivationSeconds':values[0],
                  'authorityFixtureSeconds':values[1],
                  'timingScope':'separate-from-clean-upgrade',
                  'retainedProtectionPreserved':True,'finalDaemon':'published-source'}))
PYTIMING

echo "result: ${PREV} -> ${HEAD_VER}: API down ${API_GAP} s, endpoint gap ${EP_GAP} s, host upgrade ${UPGRADE_SECONDS} s"
suite_summary
