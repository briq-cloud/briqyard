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
dapi() { curl -fsS -m 150 -H "Authorization: Bearer $TOKEN" "$@"; }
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
cleanup() {
  local rc=$?
  set +e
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
c['suspend_on_sleep'] = True
c['backup'] = {'store': 'file:///var/lib/briqyard/backups'}
c['network']['host_ports'] = [9443]
c['ingress'].update(tcp_ports='30000-32767', http='127.0.0.1:8080', advertise='127.0.0.1')
c['registry_mirrors'] = {'docker.io': 'http://127.0.0.1:7440'}
c['capacity'] = {'memory_mb': 12288, 'vcpus': 24}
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

# Rollback rehearsal: state made on the head, then the fleet first and the host after it back to
# the previous release. Every check runs; the table of clock offsets is printed, not judged twice.
api() { dapi -H 'Content-Type: application/json' "$@"; }
ALPINE_PIN=docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f
seal_seed() { # <name>: sets SEED SNAP GEN
  SEED=$(jq -n --arg ns "$NS" --arg image "$ALPINE_PIN" --arg name "$1" '{namespace:$ns,name:$name,image:$image,size:{vcpus:1,memory_mb:256},sleep:"never",start:true,egress:{mode:"none"},template_build:"sandbox-ready-v1"}' |
    api -d @- http://127.0.0.1:7420/v1/machines | jq -er .id) || return 1
  api -X POST "http://127.0.0.1:7420/v1/machines/$SEED/wait?for=running&timeout=120" >/dev/null || return 1
  local j; j=$(api -d '{"memory":true,"template":true}' "http://127.0.0.1:7420/v1/machines/$SEED/snapshots") || return 1
  SNAP=$(jq -r .id <<<"$j"); GEN=$(jq -r .clone_generation <<<"$j"); [ "$GEN" != null ]
}
clone_body() { # <name> <seed> <snap> <gen>
  jq -n --arg ns "$NS" --arg image "$ALPINE_PIN" --arg name "$1" --arg source "$2" --arg snap "$3" --arg gen "$4" \
    '{namespace:$ns,name:$name,image:$image,size:{vcpus:1,memory_mb:256},sleep:"never",start:true,cmd:["/bin/sh","-ec","sleep infinity"],sandbox_seed:{machine_id:$source,snapshot:$snap,generation:$gen,request_id:$name}}'
}
clone() { # <name> <seed> <snap> <gen>: prints the id
  local id; id=$(clone_body "$@" | api -d @- http://127.0.0.1:7420/v1/machines | jq -er .id) || return 1
  api -X POST "http://127.0.0.1:7420/v1/machines/$id/wait?for=running&timeout=120" >/dev/null && echo "$id"
}
run() { # <name> [run args]: an alpine machine that stays up
  local n=$1; shift
  local id; id=$(briqyard machine run --image alpine:3.20 --name "$n" --namespace $NS --memory 128 --sleep never "$@" -- sleep 86400 | jq -er .id) || return 1
  wait_running "$id" && echo "$id"
}
x() { local id=$1; shift; briqyard machine exec "$id" -- "$@"; }
mark() { x "$1" sh -c "echo $2 > /root/disk-mark; echo $2 > /dev/shm/mem-mark; sync"; }
disk_ok() { [ "$(x "$1" cat /root/disk-mark)" = "$2" ]; }
mem_ok() { [ "$(x "$1" cat /dev/shm/mem-mark)" = "$2" ]; }
# Seconds the guest's wall clock is behind the runner's.
off() { local g; g=$(x "$1" date +%s) || { echo 99999; return; }; echo $(( $(date +%s) - g )); }
resumed_count() { briqyard events --machine "$1" | awk '$4 == "resumed"' | wc -l; }
declare -A NAME MARK
reg() { NAME[$1]=$2; MARK[$1]=$3; }
CLOCKS=$WORK/clocks; : > "$CLOCKS"
suspend() { briqyard machine stop --suspend "$1" >/dev/null; }
wake() { # <id> <phase> <behind|right>: start a suspended machine, its memory and disk, and its clock
  local id=$1 phase=$2 want=$3 before d n=${NAME[$1]}
  before=$(resumed_count "$id")
  briqyard machine start "$id" >/dev/null && wait_running "$id"
  check "$phase: $n wakes from its memory" '[ "$(resumed_count "$id")" -gt "$before" ] && mem_ok "$id" "${MARK[$id]}"'
  check "$phase: $n keeps its disk" 'disk_ok "$id" "${MARK[$id]}"'
  d=$(off "$id"); echo "$phase | $n | $d s behind (expected $want)" | tee -a "$CLOCKS"
  if [ "$want" = right ]; then check "$phase: $n has the right time after its wake" '[ "$d" -ge -2 ] && [ "$d" -le 2 ]'
  else check "$phase: $n keeps the snapshot's time after its wake" '[ "$d" -ge 10 ]'; fi
}
alive() { # <id> <phase>: a machine that was left running
  local id=$1 phase=$2 n=${NAME[$1]}
  check "$phase: $n is the same VMM, running" '[ "$(vmm "$id")" = "${PID_OF[$id]}" ] && [ "$(briqyard machine get "$id" | jq -r .state)" = running ]'
  check "$phase: $n executes and keeps disk and memory" 'mem_ok "$id" "${MARK[$id]}" && disk_ok "$id" "${MARK[$id]}"'
}
declare -A PID_OF
snap_pids() { for id in "$@"; do PID_OF[$id]=$(vmm "$id"); done; }
bound() { sudo python3 -c 'import yaml; t = yaml.safe_load(open("/etc/briqyard/config.yaml"))["templates"]; print(t["init_ready_init_sha256"], *[r["init_sha256"] for r in t["sandbox_recipes"]])'; }
fleet_ready() { for _ in $(seq 1 90); do curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" "$FLEET/v1/hosts" 2>/dev/null | jq -e 'length == 1 and all(.state == "ready")' >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

echo "== state made on $PREV"
OR=$(run old-running) || die old-running; reg $OR old-running m-or; mark $OR m-or
OS=$(run old-sleeping) || die old-sleeping; reg $OS old-sleeping m-os; mark $OS m-os
seal_seed old-seed || die "seed on $PREV"; OSEED=$SEED OSNAP=$SNAP OGEN=$GEN
suspend $OS || die "suspend on $PREV"

echo "== upgrade to the head, fleet first"
sudo install -m 0755 "$HEAD_DIR/briqyard-fleet-linux-x86_64" /usr/local/bin/briqyard-fleet
sudo install -m 0755 "$HEAD_DIR/briqyard-linux-x86_64" /usr/local/bin/briqyard
sudo sed -i 's/^placement:$/placement:\n  second_choice_hosts: [local]/' /etc/briqyard/fleet.yaml
sudo systemctl restart briqyard-fleet; fleet_ready || die "head fleet"
R=/var/lib/briqyard-fleet/release; sudo rm -rf $R; sudo mkdir -p $R; sudo cp "$HEAD_DIR"/* $R/
HEAD_VER=$(briqyard --version | awk '{print $2}')
fleet host upgrade local --release "file://$R" || die "upgrade"
fleet_ready || die "not ready after the upgrade"
check "head: the daemon is $HEAD_VER" '[ "$(daemon_version)" = "$HEAD_VER" ]'
check "head: the init digests are the head's" '[ "$(bound)" = "$NEW_INIT $NEW_INIT" ]'
echo "== an existing machine on the head"
sleep 15; wake $OS head behind

echo "== state made on the head"
NR=$(briqyard machine run --image python:3.12-alpine --name new-web --namespace $NS --memory 128 --port 8080 --sleep never -- sh -c 'mkdir -p /www; echo rehearsal-page > /www/index.html; exec python3 -m http.server 8080 -d /www' | jq -er .id) && wait_running $NR || die new-web
reg $NR new-web m-nr; mark $NR m-nr
WEB=$(briqyard endpoint add "$NR" 8080 | jq -r .address)
NV=$(run new-volume --volume 1G:/data) || die new-volume; reg $NV new-volume m-nv; mark $NV m-nv; x $NV sh -c 'echo volume-mark > /data/mark; sync'
NS1=$(run new-sleeping) || die new-sleeping; reg $NS1 new-sleeping m-ns; mark $NS1 m-ns
NST=$(run new-stopped) || die new-stopped; reg $NST new-stopped m-nst; mark $NST m-nst
NI=$(briqyard machine run --image alpine:3.20 --name new-idle --namespace $NS --memory 128 --sleep 1m -- sleep 86400 | jq -er .id) && wait_running $NI || die new-idle
reg $NI new-idle m-ni; mark $NI m-ni
FR=$(briqyard machine fork "$NR" --name fork-running | jq -er .id) && wait_running $FR || die fork-running
reg $FR fork-running m-nr; x $FR sh -c 'echo m-nr > /dev/shm/mem-mark'
FS=$(briqyard machine fork "$NV" --name fork-sleeping | jq -er .id) && wait_running $FS || die fork-sleeping
reg $FS fork-sleeping m-nv; x $FS sh -c 'echo m-nv > /dev/shm/mem-mark; sync'
seal_seed new-seed || die "seed on the head"; NSEED=$SEED NSNAP=$SNAP NGEN=$GEN
CR=$(clone clone-running $NSEED $NSNAP $NGEN) || die clone-running; reg $CR clone-running m-cr; mark $CR m-cr
CS=$(clone clone-sleeping $NSEED $NSNAP $NGEN) || die clone-sleeping; reg $CS clone-sleeping m-cs; mark $CS m-cs
BK=$(briqyard machine backup "$NV" | jq -er .id) || die backup
for id in $NS1 $FS $CS $OS; do suspend $id || die "suspend ${NAME[$id]}"; done
briqyard machine stop $NST >/dev/null || die stop
for _ in $(seq 1 180); do [ "$(briqyard machine get $NI | jq -r .suspended)" = true ] && break; sleep 1; done
briqyard machine get $NI | jq -c '{state,suspended,stopped_reason}'
check "head: the idle machine went to sleep by itself" '[ "$(briqyard machine get $NI | jq -r .suspended)" = true ]'
# Wake one of each on the head first, then put them back, so the head's behaviour is on record.
sleep 15
wake $NS1 head right; wake $CS head right; wake $FS head right
for id in $NS1 $CS $FS; do suspend $id || die "suspend again ${NAME[$id]}"; done
RUNNING="$OR $NR $NV $FR $CR"
snap_pids $RUNNING

echo "== rollback, the fleet first (as a fleet-only record would do it)"
for f in briqyard-fleet briqyard; do
  curl -fsSL "$REL_URL/$f-linux-x86_64" -o "$WORK/$f" || die "download $f"
  [ "$(sha256sum "$WORK/$f" | cut -d' ' -f1)" = "$(awk -v n="$f-linux-x86_64" '$2 == n {print $1}' "$WORK/prev.sums")" ] || die "$f checksum"
  sudo install -m 0755 "$WORK/$f" /usr/local/bin/$f
done
sudo systemctl restart --no-block briqyard-fleet; sleep 8
check "rollback: $PREV's fleet refuses second_choice_hosts" '! curl -fsS -m 5 -H "Authorization: Bearer $TOKEN" "$FLEET/v1/status" >/dev/null 2>&1'
sudo journalctl -u briqyard-fleet -n 40 --no-pager -o cat | grep -m3 -i second_choice | cut -c1-200
sudo sed -i '/second_choice_hosts/d' /etc/briqyard/fleet.yaml
sudo systemctl reset-failed briqyard-fleet; sudo timeout 60 systemctl restart briqyard-fleet
check "rollback: without the key the older fleet serves the newer host, ready" 'fleet_ready && [ "$(hostf .version)" = "$HEAD_VER" ]'
check "mixed: a create through the older fleet on the newer host" 'M=$(fleet machine run --image alpine:3.20 --name mixed --namespace $NS --memory 128 -- sleep 600 | jq -er .id) && wait_running "$M" && [ "$(x "$M" echo up)" = up ]'
echo "== rollback of the host through the older fleet"
classes=(); [ -z "$CLASSES" ] || classes=(--runtime-class "$CLASSES")
out=$(timeout 600 env BRIQYARD_URL=$FLEET briqyard host upgrade local --release "$REL_URL" --stay-draining --require-ready "${classes[@]}" 2>&1); rrc=$?
echo "$out" | sed 's/^/       /'
check "rollback: the older fleet's host upgrade to $PREV succeeds" '[ "$rrc" = 0 ]'
fleet host undrain local >/dev/null 2>&1
check "rollback: the host is ready on $PREV" 'fleet_ready && [ "$(daemon_version)" = "$PREV_VER" ]'
[ "$(daemon_version)" = "$PREV_VER" ] || { sudo journalctl -u briqyardd -n 60 --no-pager -o cat | cut -c1-300; die "the host did not go back"; }
check "rollback: the init digests are $PREV's again" '[ "$(bound)" = "$OLD_INIT $OLD_INIT" ]'
check "rollback: no condition says recovery_unresolved" '! briqyard status | grep -q recovery_unresolved'

echo "== after the rollback"
for id in $RUNNING; do alive $id rolled-back; done
check "rolled-back: the endpoint serves" '[ "$(curl -fsS -m 5 "http://$WEB/")" = rehearsal-page ]'
check "rolled-back: the volume file" '[ "$(x $NV cat /data/mark)" = volume-mark ]'
sleep 15
for id in $OS $NS1 $CS $FS; do wake $id rolled-back behind; done
before=$(resumed_count $NI); d=$(off $NI); echo "rolled-back | new-idle (woken by exec) | $d s behind (expected behind)" | tee -a "$CLOCKS"
check "rolled-back: the idle-slept machine wakes on exec with memory and disk" '[ "$(resumed_count $NI)" -gt "$before" ] && mem_ok $NI m-ni && disk_ok $NI m-ni'
briqyard machine start $NST >/dev/null
check "rolled-back: the machine stopped on the head starts, disk kept, right time" 'wait_running $NST && disk_ok $NST m-nst && [ "$(off $NST)" -le 2 ]'
for id in $NR $NS1 $CS; do
  briqyard machine restart $id >/dev/null
  check "rolled-back: ${NAME[$id]} cold boots on its root disk, disk kept, right time" 'wait_running $id && disk_ok $id ${MARK[$id]} && [ "$(off $id)" -le 2 ]'
done
F2=$(briqyard machine fork "$NV" --name fork-after | jq -er .id)
check "rolled-back: a fork of a machine made on the head runs with its data" 'wait_running "$F2" && disk_ok "$F2" m-nv'
code=$(clone_body from-new-seed $NSEED $NSNAP $NGEN | curl -sS -o "$WORK/new.out" -w '%{http_code}' -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @- http://127.0.0.1:7420/v1/machines)
echo "       clone of the head's seed on $PREV: HTTP $code $(head -c 200 "$WORK/new.out")"
check "rolled-back: a seed sealed on the head is refused with a client error" '[ "$code" -ge 400 ] && [ "$code" -lt 500 ]'
C0=$(clone from-old-seed $OSEED $OSNAP $OGEN)
check "rolled-back: the seed sealed on $PREV before the upgrade still clones" '[ -n "$C0" ] && [ "$(x "$C0" echo sealed)" = sealed ]'
BR=$(briqyard machine restore --from "$NV" --backup "$BK" --namespace $NS --name restored | jq -er .id)
check "rolled-back: a backup made on the head restores" 'wait_running "$BR" && [ "$(x "$BR" cat /data/mark)" = volume-mark ]'
N2=$(run after-rollback)
check "rolled-back: a new create runs with the right time" '[ -n "$N2" ] && [ "$(off "$N2")" -le 2 ]'

echo "== forward again"
for id in $OS $FS; do suspend $id || die "suspend ${NAME[$id]}"; done
RUNNING="$OR $NV $FR $CR"; snap_pids $RUNNING
sudo install -m 0755 "$HEAD_DIR/briqyard-fleet-linux-x86_64" /usr/local/bin/briqyard-fleet
sudo install -m 0755 "$HEAD_DIR/briqyard-linux-x86_64" /usr/local/bin/briqyard
sudo systemctl restart briqyard-fleet; fleet_ready || die "head fleet again"
check "forward: the host upgrade succeeds again" 'fleet host upgrade local --release "file://$R"'
check "forward: ready on the head" 'fleet_ready && [ "$(daemon_version)" = "$HEAD_VER" ]'
for id in $RUNNING; do alive $id forward; done
sleep 15
wake $OS forward behind; wake $FS forward right

echo "== clocks"; cat "$CLOCKS"
{ echo '### rollback rehearsal clocks'; cat "$CLOCKS"; } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "result: ${PREV} -> ${HEAD_VER} -> ${PREV} -> ${HEAD_VER}"
suite_summary
