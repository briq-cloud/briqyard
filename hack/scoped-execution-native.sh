#!/usr/bin/env bash
# Disposable native CI host after native-ci.sh installation. Builds must match this source.
# cargo build --release -p briqyard-testing --features scoped-native --bin scoped-execution-native
# Reuses native-ci.sh's checked bootstrap and install-dev.sh; never a shared dev host.
set -euo pipefail
MODE=${1:-full}
HANDOVER_DIRECTORY=
if [ "$MODE" = handover-protect ] || [ "$MODE" = handover-cleanup ]; then
  HANDOVER_DIRECTORY=${2:?handover fixture directory}
  AUTHORITY_BINARY=${3:-/usr/local/bin/briqyard-fleet}
else
  AUTHORITY_BINARY=${2:-/usr/local/bin/briqyard-fleet}
fi
case "$MODE" in full|standalone|handover-prepare|handover-protect|handover-cleanup) ;; *) echo 'invalid scoped fixture mode' >&2; exit 2 ;; esac
[ -x "$AUTHORITY_BINARY" ] || { echo 'authority binary unavailable' >&2; exit 2; }
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
[ "$(uname -s)" = Linux ] && [ -c /dev/kvm ] || { echo 'requires Linux KVM' >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
TARGET=${CARGO_TARGET_DIR:-$ROOT/target}
DRIVER=$TARGET/release/scoped-execution-native
FLEET_TEST_PATH=$TARGET/scoped-native-fleet-test
if [ "$MODE" = full ] || [ "$MODE" = handover-protect ]; then
  [ -f "$FLEET_TEST_PATH" ] || { echo 'build the native fleet test receipt first' >&2; exit 2; }
  FLEET_TEST=$(cat "$FLEET_TEST_PATH")
  [ -x "$FLEET_TEST" ] || { echo 'native fleet test binary unavailable' >&2; exit 2; }
fi
[ -x "$DRIVER" ] || { echo 'build scoped-execution-native first' >&2; exit 2; }
if [ "$MODE" = handover-cleanup ]; then
  [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
  [ "$(uname -s)" = Linux ] && [ -c /dev/kvm ] || { echo 'requires Linux KVM' >&2; exit 2; }
  [[ "$HANDOVER_DIRECTORY" =~ ^/var/lib/briqyard/scoped-native\.[A-Za-z0-9]+$ ]] || exit 2
  sudo test -s "$HANDOVER_DIRECTORY/handover.json" || { echo 'handover fixture metadata unavailable' >&2; exit 2; }
  BRIQYARD_TOKEN=$(sudo cat "$HANDOVER_DIRECTORY/host-admin")
  export BRIQYARD_TOKEN
  sudo "$DRIVER" drain "$HANDOVER_DIRECTORY"
  handover_namespace=$(sudo python3 - "$HANDOVER_DIRECTORY/handover.json" <<'PY'
import json,sys
from pathlib import Path
print(json.loads(Path(sys.argv[1]).read_bytes())["namespace"])
PY
)
  for id in $(briqyard machine ls --namespace "$handover_namespace" 2>/dev/null | awk 'NR>1{print $1}'); do
    timeout 90 briqyard machine rm "$id" >/dev/null 2>&1 || exit 1
  done
  timeout 90 briqyard namespace gateway rm "$handover_namespace" >/dev/null 2>&1 || true
  briqyard namespace rm "$handover_namespace" >/dev/null
  sudo cp "$HANDOVER_DIRECTORY/host-original.yaml" /etc/briqyard/config.yaml
  sudo systemctl restart briqyardd
  timeout 120 bash -c 'until briqyard status >/dev/null 2>&1; do sleep 1; done'
  sudo rm -rf "$HANDOVER_DIRECTORY"
  exit 0
fi
if [ "$MODE" = handover-protect ]; then
  [ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'requires a disposable GitHub-hosted runner' >&2; exit 2; }
  [ "$(uname -s)" = Linux ] && [ -c /dev/kvm ] || { echo 'requires Linux KVM' >&2; exit 2; }
  [[ "$HANDOVER_DIRECTORY" =~ ^/var/lib/briqyard/scoped-native\.[A-Za-z0-9]+$ ]] || exit 2
  sudo test -s "$HANDOVER_DIRECTORY/handover.json" || { echo 'handover fixture metadata unavailable' >&2; exit 2; }
  mapfile -t values < <(sudo python3 - "$HANDOVER_DIRECTORY/handover.json" <<'PY'
import json,sys
from pathlib import Path
value=json.loads(Path(sys.argv[1]).read_bytes())
for key in ("namespace","machine","sibling"):
    item=value.get(key)
    if not isinstance(item,str) or not item or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in item):
        raise SystemExit(1)
    print(item)
PY
)
  [ "${#values[@]}" = 3 ] || { echo 'handover fixture metadata invalid' >&2; exit 1; }
  T=${values[0]}; M=${values[1]}; S=${values[2]}
  sudo env RUNNER_ENVIRONMENT=github-hosted BRIQYARD_NATIVE_DIRECTORY="$HANDOVER_DIRECTORY" \
    BRIQYARD_NATIVE_DRIVER="$DRIVER" BRIQYARD_NATIVE_NAMESPACE="$T" \
    BRIQYARD_NATIVE_MACHINE="$M" BRIQYARD_NATIVE_SIBLING="$S" \
    bash -c 'umask 077; exec timeout 210 "$1" --ignored --exact execution_service::native::renewable_service_callback_host_guest --nocapture 2> "$2/callback-diagnostics.jsonl"' _ "$FLEET_TEST" "$HANDOVER_DIRECTORY"
  sudo test -s "$HANDOVER_DIRECTORY/protection-deadline" || { echo 'renewable callback did not record its deadline' >&2; exit 1; }
  sudo python3 - "$HANDOVER_DIRECTORY" <<'PY'
import json,sys,time,yaml
from pathlib import Path
directory=Path(sys.argv[1])
config=yaml.safe_load(Path('/etc/briqyard/config.yaml').read_bytes())
state=Path(config['data_dir'])/'state'/'execution-idle-protection'
rows=[]
paths=sorted(state.glob('*.json'))
if len(paths)>4096:
    raise SystemExit('native protection receipt count exceeds its bound')
now_ms=int(time.time()*1000)
for path in paths:
    if path.is_symlink() or path.stat().st_size>4*1024*1024:
        raise SystemExit('native protection receipt file is unsafe or too large')
    record=json.loads(path.read_bytes())
    if not isinstance(record,dict):
        raise SystemExit('native protection receipt record is invalid')
    if record.get('operation_envelope_ms') != 80000:
        continue
    if (not isinstance(record.get('admission'),str) or not isinstance(record.get('expires_at_ms'),int)
        or not isinstance(record.get('targets'),list) or not record['targets']):
        raise SystemExit('native renewable receipt is incomplete')
    expiry=record['expires_at_ms']
    if not now_ms-120_000 <= expiry <= now_ms+80_000:
        raise SystemExit('native renewable receipt expiry is outside its bound')
    rows.append({'admission':record['admission'],'expiresAtMs':expiry,
                 'operationEnvelopeMs':record['operation_envelope_ms']})
if not rows:
    raise SystemExit('no committed 80-second native protection receipt')
deadline=int((directory/'protection-deadline').read_text().strip())
if not any(row['expiresAtMs'] == deadline for row in rows):
    raise SystemExit('native receipt does not match the committed callback deadline')
(directory/'handover-protection.json').write_text(json.dumps(
    {'schema':1,'operation':'renewable_callback_guest_passed','receipts':rows},sort_keys=True)+'\n')
PY
  printf 'scoped native: renewable callback completed and real protection receipt retained\n'
  exit 0
fi
export BRIQYARD_URL=http://127.0.0.1:7420
# No arbitrary endpoint overrides: this fixture owns the disposable local host.
unset BRIQYARD_TOKEN BRIQYARD_TLS_FINGERPRINT
T=scoped-native-$$
D=$(sudo mktemp -d /var/lib/briqyard/scoped-native.XXXXXX)
AUTHORITY_PID=
CONFIG_SAVED=0
PHASE=save_config
# Report only a fixed phase, never the command or its expanded credentials.
trap 'printf "scoped native: failed phase=%s\n" "$PHASE" >&2' ERR
cleanup() {
  local rc=$?
  set +e
  if [ "$MODE" = handover-prepare ] && [ "$rc" = 0 ] && sudo test -s "$D/handover.json"; then
    printf 'scoped native: handover fixture prepared\n'
    exit 0
  fi
  if [ "$rc" != 0 ]; then
    # Bound both entries and bytes; the parser emits closed categories only.
    sudo journalctl -u briqyardd --no-pager -n 128 -o cat |
      python3 hack/scoped-execution-diagnostics.py
    if sudo test -f "$D/authority-diagnostics.jsonl"; then
      sudo cat "$D/authority-diagnostics.jsonl" | python3 hack/scoped-execution-diagnostics.py
    fi
    if sudo test -f "$D/callback-diagnostics.jsonl"; then
      sudo cat "$D/callback-diagnostics.jsonl" | python3 hack/scoped-execution-diagnostics.py
    fi
  fi
  if [ -n "$AUTHORITY_PID" ]; then
    local authority_child
    authority_child=$(sudo cat "$D/authority.pid" 2>/dev/null)
    if [[ "$authority_child" =~ ^[0-9]+$ ]]; then sudo kill -TERM "$authority_child" 2>/dev/null; fi
    sudo kill -TERM "$AUTHORITY_PID" 2>/dev/null
    wait "$AUTHORITY_PID" 2>/dev/null
  fi
  sudo "$DRIVER" drain "$D" || { echo "scoped native: cleanup protection drain failed" >&2; rc=1; }
  for id in $(briqyard machine ls --namespace "$T" 2>/dev/null | awk 'NR>1{print $1}'); do
    timeout 90 briqyard machine rm "$id" >/dev/null 2>&1 || rc=1
  done
  timeout 90 briqyard namespace gateway rm "$T" >/dev/null 2>&1 || true
  briqyard namespace rm "$T" >/dev/null 2>&1 || { echo "scoped native: cleanup namespace failed" >&2; rc=1; }
  namespaces=$(briqyard namespace ls) || rc=1
  if ! printf '%s' "$namespaces" | jq -e --arg ns "$T" 'all(.[]; .id != $ns)' >/dev/null; then rc=1; fi
  # The retained compatibility floor belongs to this disposable fixture and is never removed.
  if [ "$CONFIG_SAVED" = 1 ]; then
    sudo cp "$D/host-original.yaml" /etc/briqyard/config.yaml || rc=1
    sudo systemctl restart briqyardd || rc=1
  fi
  sudo rm -rf "$D"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
sudo cp /etc/briqyard/config.yaml "$D/host-original.yaml"
CONFIG_SAVED=1
PHASE=provision_keys
sudo "$DRIVER" provision "$D"
PHASE=certificate
sudo openssl req -x509 -newkey ed25519 -nodes -keyout "$D/key.pem" -out "$D/cert.pem" -days 1 -subj /CN=scoped-native >/dev/null 2>&1
PHASE=configure
if [ "$MODE" = full ] || [ "$MODE" = handover-prepare ]; then
  sudo systemctl stop briqyardd
fi
sudo python3 - "$D" "$MODE" <<'PY'
import json, os, secrets, sys
from pathlib import Path
import yaml
p=Path(sys.argv[1]); config=Path('/etc/briqyard/config.yaml')
host=yaml.safe_load(config.read_text())
credentials={role:secrets.token_hex(32) for role in ('host_installer','host_execution','central_installer','gateway','fleet_administrator')}
credentials['host_administrator']=host.get('token','')
# Administrator references are distinct and never used by the scoped driver.
if not credentials['host_administrator']:
    credentials['host_administrator']=secrets.token_hex(32)
    host['token']=credentials['host_administrator']
(p/'credentials.json').write_text(json.dumps(credentials))
(p/'host-admin').write_text(credentials['host_administrator'])
(p/'fleet-admin').write_text(credentials['fleet_administrator'])
channel=dict(listen='127.0.0.1:7441',cert=str(p/'cert.pem'),key=str(p/'key.pem'),journal=str(p/'host-journal'),credentials=str(p/'credentials.json'),verification_keys=str(p/'verification.json'),central_issuer='central',authority_issuer='authority',audience='runtime')
host['execution']=channel
config.write_text(yaml.safe_dump(host,sort_keys=False))
# Host identity comes from the daemon's persisted operator-owned metadata, not the request.
state=Path(host['data_dir'])/'state'
host_id=(state/'meta/host_id.json').read_text()
if sys.argv[2] == 'full':
    receipts = state / 'execution-idle-protection'
    if any(receipts.iterdir()):
        raise SystemExit('expected empty disposable receipt store')
    os.umask(0o077)
    for i in range(4096):
        admission = 'idle-2' if i == 0 else f'legacy-{i}'
        target = dict(host=host_id, machine=f'm_gone_{i}', namespace='gone', run='old', placement='old')
        record = dict(admission=admission, targets=[target], expires_at_ms=1)
        if i == 4095:
            record['operation_envelope_ms'] = 80000
        with (receipts / f'{admission}.json').open('x') as f:
            json.dump(record, f)
import subprocess
fingerprint=subprocess.check_output(['openssl','x509','-in',str(p/'cert.pem'),'-noout','-fingerprint','-sha256'],text=True).strip().split('=',1)[1].replace(':','').lower()
authority_channel=dict(channel,listen='127.0.0.1:7442',journal=str(p/'authority-journal'))
authority=dict(execution=dict(channel=authority_channel,host_id=host_id,host_url='https://127.0.0.1:7441',authority='native',key_id='native-authority',signing_key=str(p/'authority.pk8')),host_tls_fingerprint=fingerprint,host_administrator_file=str(p/'host-admin'),fleet_administrator_file=str(p/'fleet-admin'))
(p/'authority.yaml').write_text(yaml.safe_dump(authority,sort_keys=False))
for file in p.iterdir():
    os.chmod(file,0o600)
PY
# CLI setup and cleanup use the ordinary local API; guest commands below use only scoped TLS.
PHASE=host_start
BRIQYARD_TOKEN=$(sudo cat "$D/host-admin")
export BRIQYARD_TOKEN
sudo systemctl restart briqyardd
if [ "$MODE" != handover-prepare ]; then
  PHASE=authority_start
  sudo env BRIQYARD_LOG=off,execution_installation=warn bash -c 'umask 077; echo "$$" > "$1/authority.pid"; exec "$2" --config "$1/authority.yaml" authority > "$1/authority-diagnostics.jsonl" 2>&1' _ "$D" "$AUTHORITY_BINARY" &
  AUTHORITY_PID=$!
fi
# A single bounded startup observation; no exec request is retried.
PHASE=host_ready
timeout 120 bash -c 'until briqyard status >/dev/null 2>&1; do sleep 1; done'
PHASE=gateway
# Reuse the native suite's server image; Alpine does not ship an httpd executable.
briqyard namespace gateway set "$T" --image python:3.12-alpine --memory 128 --port 3128 -- python3 -m http.server 3128 >/dev/null
PHASE=primary
M=$(briqyard machine run --namespace "$T" --name primary --image alpine:3.20 --memory 128 --egress via:gateway+siblings -l briq_id=native-primary -l "team=$T" -- sleep 3600 | jq -er .id)
PHASE=sibling
S=$(briqyard machine run --namespace "$T" --name sibling --image alpine:3.20 --memory 128 -l briq_id=native-sibling -l "team=$T" -- sleep 3600 | jq -er .id)
if [ "$MODE" = handover-prepare ]; then
  sudo python3 - "$D/handover.json" "$T" "$M" "$S" <<'PY'
import json,os,sys
from pathlib import Path
Path(sys.argv[1]).write_text(json.dumps(
    {'schema':1,'namespace':sys.argv[2],'machine':sys.argv[3],'sibling':sys.argv[4]},
    sort_keys=True)+'\n')
os.chmod(sys.argv[1],0o600)
PY
  printf '%s\n' "$D" > "$RUNNER_TEMP/handover-protection-directory"
  chmod 600 "$RUNNER_TEMP/handover-protection-directory"
  printf 'scoped native: handover fixture prepared\n'
  exit 0
fi
PHASE=scoped_dispatch
sudo "$DRIVER" run "$D" "$T" "$M" "$S"
if [ "$MODE" = standalone ]; then
  PHASE=authority_binding
  # The safe projection is intentionally written by the runner, not by sudo.
  # shellcheck disable=SC2024
  sudo python3 hack/native-mixed-authority.py authority "${3:?binding input}" "$D" "$DRIVER" > "${4:?binding output}"
  printf 'scoped native: standalone authority contract passed; callback service not exercised\n'
  exit 0
fi

# The fixture uses the production Service constructor with its explicitly configured
# callback. The preceding standalone authority has no callback and remains legacy.
PHASE=legacy_authority_stop
AUTHORITY_CHILD=$(sudo cat "$D/authority.pid")
[[ "$AUTHORITY_CHILD" =~ ^[0-9]+$ ]] || exit 1
sudo kill -TERM "$AUTHORITY_CHILD"
wait "$AUTHORITY_PID"
AUTHORITY_PID=
PHASE=renewable_service_callback_guest
sudo env RUNNER_ENVIRONMENT=github-hosted BRIQYARD_NATIVE_DIRECTORY="$D" \
  BRIQYARD_NATIVE_DRIVER="$DRIVER" BRIQYARD_NATIVE_NAMESPACE="$T" \
  BRIQYARD_NATIVE_MACHINE="$M" BRIQYARD_NATIVE_SIBLING="$S" \
  bash -c 'umask 077; exec timeout 210 "$1" --ignored --exact execution_service::native::renewable_service_callback_host_guest --nocapture 2> "$2/callback-diagnostics.jsonl"' _ "$FLEET_TEST" "$D"
PHASE=renewable_side_effects
[ "$(briqyard machine exec "$M" -- wc -l /tmp/scoped-renewable-counter | awk '{print $1}')" = 3 ]
PHASE=host_regressions
cargo test --release --locked -p briqyardd active_commit_cannot_reconstruct_expired_initial_monotonic_authority -- --exact guestc::active_lease::tests::active_commit_cannot_reconstruct_expired_initial_monotonic_authority
cargo test --release --locked -p briqyardd terminal_owner_remains_distinct_from_abandoned_until_finish_fsync -- --exact guestc::active_operations::tests::terminal_owner_remains_distinct_from_abandoned_until_finish_fsync
printf 'scoped native: renewable Service callback/guest and host regression qualification passed\n'
