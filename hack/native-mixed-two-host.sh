#!/usr/bin/env bash
# Previous published daemons, candidate fleet: disposable native-upgrade fixture only.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || exit 2
PREV=${1:?previous tag}
PREVIOUS=$(cd "${2:?previous checkout}" && pwd)
HEAD_DIR=$(cd "${3:?candidate assets}" && pwd)
SUMS=${4:?previous checksums}
HANDOVER_QUALIFICATION=${5:-0}
LOCAL_PROBE=${6:-}
LOCAL_PROBE_NS=${7:-}
[[ "$PREV" =~ ^v[0-9]+[.][0-9]+[.][0-9]+(-[0-9A-Za-z.]+)?$ ]] || exit 2
case "$HANDOVER_QUALIFICATION" in 0) ;; 1) [ -n "$LOCAL_PROBE" ] && [ -n "$LOCAL_PROBE_NS" ] || exit 2 ;; *) exit 2 ;; esac
HARNESS=$(cd "$(dirname "$0")" && pwd)
PROBE=$RUNNER_TEMP/two-host-probe
SECOND=$PROBE/second-host
[ -x "$SECOND" ] || exit 2
WORK=$(mktemp -d)
RECEIPT=$PWD/native-logs/mixed-two-host-contract.json
changed=0
contract_started=0
phase=capture
sudo cp /etc/briqyard/fleet.yaml "$WORK/fleet.yaml"
sudo python3 "$HARNESS/native-mixed-contract.py" --capture > "$WORK/original.json"
cleanup() {
  rc=$?
  trap - EXIT
  set +e
  restored=1
  if [ "$changed" = 1 ]; then
    restored=0
    # Static hosts survive config removal in the durable registry. Observe the owned
    # second host empty while it is still polled, then remove its configuration.
    empty=0
    cleanup_mode=()
    [ "$contract_started" = 1 ] || cleanup_mode=(--before-contract)
    python3 "$HARNESS/native-mixed-two-host-contract.py" --fixture-empty "${cleanup_mode[@]}" && empty=1
    if sudo install -m 0644 "$WORK/fleet.yaml" /etc/briqyard/fleet.yaml && sudo systemctl restart briqyard-fleet &&
      [ "$empty" = 1 ]; then
      # Wait only on reads before the one-shot retirement POST.
      available=0
      for _ in $(seq 1 30); do
        if curl -fsS -H "Authorization: Bearer $BRIQYARD_TOKEN" http://127.0.0.1:7430/v1/hosts |
          jq -e 'any(.id == "local" and .state == "ready")' >/dev/null; then available=1; break; fi
        sleep 1
      done
      if [ "$available" = 1 ] && python3 "$HARNESS/native-mixed-two-host-contract.py" --retire-fixture-host "${cleanup_mode[@]}"; then
        for _ in $(seq 1 60); do
          if curl -fsS -H "Authorization: Bearer $BRIQYARD_TOKEN" http://127.0.0.1:7430/v1/hosts |
            jq -e 'length == 1 and .[0].id == "local" and .[0].state == "ready"' >/dev/null; then restored=1; break; fi
          sleep 1
        done
      fi
    fi
    if [ "$restored" = 1 ]; then
      sudo python3 "$HARNESS/native-mixed-contract.py" --capture > "$WORK/restored.json" || restored=0
      if [ "$restored" = 1 ]; then
        python3 - "$WORK/original.json" "$WORK/restored.json" "$HANDOVER_QUALIFICATION" \
          "$HEAD_DIR/SHA256SUMS-x86_64" <<'PY' || restored=0
import json,sys
from pathlib import Path
original=json.loads(Path(sys.argv[1]).read_bytes())
restored=json.loads(Path(sys.argv[2]).read_bytes())
if sys.argv[3] == '1':
    candidate, = [sha for sha, name in map(str.split, Path(sys.argv[4]).read_text().splitlines())
                  if name == 'briqyardd-linux-x86_64']
    if restored['binaries']['briqyardd']['sha256'] != candidate or restored['processSha256']['briqyardd'] != candidate:
        raise SystemExit(1)
    original['binaries']['briqyardd'] = restored['binaries']['briqyardd']
    original['processSha256']['briqyardd'] = candidate
if original != restored:
    raise SystemExit(1)
PY
      fi
    fi
  fi
  python3 - "$RECEIPT" "$restored" "$phase" "$rc" <<'PY' || rc=1
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
v=json.loads(p.read_bytes()) if p.exists() else {'schema':1,'passed':False,'cleanup':'not-started'}
v['fleetConfigurationRestored']=sys.argv[2]=='1'
if sys.argv[4] != '0' or not v['fleetConfigurationRestored']:
    v['failedPhase']=sys.argv[3] if sys.argv[4] != '0' else 'restore-fleet'
v['passed']=v['passed'] and v['fleetConfigurationRestored']
p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
PY
  [ "$restored" = 1 ] || rc=1
  if [ "$HANDOVER_QUALIFICATION" = 1 ] && [ -f native-logs/handover-qualification.json ]; then
    python3 - native-logs/handover-qualification.json "$rc" <<'PY' || rc=1
import json,sys
from pathlib import Path
p=Path(sys.argv[1])
v=json.loads(p.read_bytes())
v['fleetCleanupVerified']=sys.argv[2]=='0'
v['passed']=v['passed'] and v['fleetCleanupVerified']
p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
PY
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

# The candidate must know the second host before the old bootstrap requests its pool key.
changed=1
phase=configure-static-fleet
sudo python3 - <<'PY'
from pathlib import Path
import yaml
p=Path('/etc/briqyard/fleet.yaml'); c=yaml.safe_load(p.read_text())
if len(c['hosts']) != 1 or c['hosts'][0]['id'] != 'local': raise SystemExit(1)
c['listen']='0.0.0.0:7430'; c['tls']='off'
c['hosts'].append({'id':'fc2','url':'http://127.0.0.2:27420','token':'mixed-fc2-token','region':'mixed-second'})
p.write_text(yaml.safe_dump(c,sort_keys=False))
PY
phase=restart-static-fleet
sudo systemctl restart briqyard-fleet
phase=install-previous-nested-daemon
git -C "$PREVIOUS" archive HEAD > "$WORK/previous.tar"
scp_opts=(-i "$PROBE/key" -P 2222 -o UserKnownHostsFile="$PROBE/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes)
scp "${scp_opts[@]}" "$WORK/previous.tar" ubuntu@127.0.0.1:/tmp/mixed-previous.tar
"$SECOND" install -d -m 0755 -o ubuntu -g ubuntu /tmp/mixed-contract
scp "${scp_opts[@]}" "$HARNESS/native-clone-contract.py" "$HARNESS/native-mixed-contract.py" \
  "$HARNESS/native-mixed-two-host-contract.py" ubuntu@127.0.0.1:/tmp/mixed-contract/
"$SECOND" bash -s -- "$PREV" <<'GUEST'
set -euo pipefail
PREV=$1
mkdir -p /srv/mixed-previous
tar -C /srv/mixed-previous -xf /tmp/mixed-previous.tar
cd /srv/mixed-previous
env BRIQYARD_RELEASE="https://github.com/briq-cloud/briqyard/releases/download/$PREV" \
  BRIQYARD_POOL_FILE_GB=15 BRIQYARD_ARC_GB=1 BRIQYARD_TOKEN=mixed-fc2-token \
  FLEET_URL=http://10.0.2.2:7430 ADVERTISE=http://127.0.0.2:27420 \
  LISTEN=127.0.0.1:7420 ALLOWED_CLIENTS=10.0.2.0/24,127.0.0.1/32 bash hack/bootstrap-host.sh
python3 - <<'PY'
from pathlib import Path
import yaml
p=Path('/etc/briqyard/config.yaml'); c=yaml.safe_load(p.read_text())
c['registry_mirrors']={'docker.io':'http://10.0.2.2:7440'}
c['api_tls']=False; c['listen']='0.0.0.0:7420'
c['ingress']['bind']='0.0.0.0'; c['ingress']['http']='0.0.0.0:8080'
c['capacity']={'memory_mb':3840,'reserved_memory_mb':512,'vcpus':8}
c.setdefault('conditions',{})['memory_pct']=95
p.write_text(yaml.safe_dump(c,sort_keys=False))
PY
systemctl restart briqyardd
GUEST
if [ "$HANDOVER_QUALIFICATION" = 1 ]; then
  phase=nested-fleet-ssh-preflight
  FLEET_PUBLIC_KEY=$(sudo bash -c 'key=$(</etc/briqyard/fleet_ssh_key.pub); printf "%s" "$key"')
  [[ "$FLEET_PUBLIC_KEY" == ssh-ed25519\ * ]] || { echo 'fleet SSH public key is unavailable' >&2; exit 1; }
  "$SECOND" bash -c 'install -d -m 0700 /root/.ssh; touch /root/.ssh/authorized_keys; grep -qxF "$1" /root/.ssh/authorized_keys || printf "%s\n" "$1" >> /root/.ssh/authorized_keys; chmod 0600 /root/.ssh/authorized_keys' _ "$FLEET_PUBLIC_KEY"
  sudo install -d -m 0700 /root/.ssh
  sudo touch /root/.ssh/config
  if ! sudo grep -qx 'Host 127.0.0.2' /root/.ssh/config; then
    printf 'Host 127.0.0.2\n  Port 2222\n' | sudo tee -a /root/.ssh/config >/dev/null
  fi
  sudo chmod 0600 /root/.ssh/config
  sudo ssh -G 127.0.0.2 | awk '$1 == "port" && $2 == "2222" {ok=1} END {exit !ok}' || {
    echo 'nested fleet SSH alias does not resolve to forwarded port 2222' >&2; exit 1;
  }
  sudo ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile=/var/lib/briqyard-fleet/known_hosts -i /etc/briqyard/fleet_ssh_key \
    root@127.0.0.2 true || { echo 'nested fleet SSH preflight failed' >&2; exit 1; }
  sudo ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=/var/lib/briqyard-fleet/known_hosts -i /etc/briqyard/fleet_ssh_key \
    root@127.0.0.2 true || { echo 'pinned nested fleet SSH preflight failed' >&2; exit 1; }
fi
phase=await-mixed-fleet
ready=0
for _ in $(seq 1 90); do
  if curl -fsS -H "Authorization: Bearer $BRIQYARD_TOKEN" http://127.0.0.1:7430/v1/hosts |
    jq -e 'length == 2 and all(.state == "ready" and .capacity.memory_mb > 0)' >/dev/null; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || exit 1
sudo python3 "$HARNESS/native-mixed-contract.py" --capture > "$WORK/local.json"
"$SECOND" python3 /tmp/mixed-contract/native-mixed-two-host-contract.py --capture-daemon > "$WORK/second.json"
# Set before invoking any contract request: a missing receipt after this point is uncertainty.
contract_started=1
phase=mixed-fleet-contract
python3 "$HARNESS/native-mixed-two-host-contract.py" "$WORK/local.json" "$WORK/second.json" \
  "$PREV" "$HEAD_DIR" "$SUMS" "$SECOND" "$RECEIPT"
if [ "$HANDOVER_QUALIFICATION" = 1 ]; then
  phase=handover-qualification
  bash "$HARNESS/native-handover-qualification.sh" "$PREV" "$HEAD_DIR" "$SUMS" "$SECOND" \
    "$LOCAL_PROBE" "$LOCAL_PROBE_NS"
fi
