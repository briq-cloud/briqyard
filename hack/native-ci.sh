#!/usr/bin/env bash
# Fresh, disposable Linux KVM host only. No Lima or shared host state.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || { echo 'native-ci.sh requires a disposable GitHub-hosted runner' >&2; exit 2; }
# A daemon that does not start leaves only "see journalctl" in the log: print it on any failure.
journal_on_failure() {
  [ "$1" = 0 ] || sudo journalctl -u briqyardd -u briqyard-fleet --no-pager -n 60 >&2 || true
}
trap 'journal_on_failure $?' EXIT
HARNESS=$(cd "$(dirname "$0")" && pwd)
cd "${1:-$HARNESS/..}"
# Docker's host-wide FORWARD drop policy also sees packets accepted by briqyard's
# own nftables chains. This disposable runner is exclusively a briqyard host.
sudo iptables -S FORWARD
sudo systemctl stop docker.service docker.socket
sudo iptables -P FORWARD ACCEPT
TARGET=${CARGO_TARGET_DIR:-$PWD/target}
R=$PWD/native-release
mkdir -p "$R"
for b in briqyardd briqyard briqyard-fleet; do cp "$TARGET/release/$b" "$R/$b-linux-x86_64"; done
cp "$TARGET/x86_64-unknown-linux-musl/release/briqyard-init" "$R/briqyard-init-linux-x86_64"
# Checked bundle; bootstrap verifies its internal source, patch and binary evidence. The published
# one, unless the caller names the bundle to qualify (NATIVE_FIRECRACKER_BUNDLE, a file made by
# hack/firecracker/package.py).
B=firecracker-checked-linux-x86_64.tar.gz
BSHA=2e410f2e852d9898fc0193afe28f3c4606421cef58b30fb64bbb69618ec1a65c
if [ -n "${NATIVE_FIRECRACKER_BUNDLE:-}" ]; then
  cp "$NATIVE_FIRECRACKER_BUNDLE" "$R/$B"
  BSHA=$(sha256sum "$R/$B" | awk '{print $1}')
else
  curl -fsSL "https://github.com/briq-cloud/briqyard/releases/download/v0.1.17/$B" -o "$R/$B"
  echo "$BSHA  $R/$B" | sha256sum -c -
fi
# The nested class (ADR 0088) when the caller built its kernel: the release then holds its
# three files, and the bootstrap serves the class.
NESTED_FILES=()
if [ -n "${NATIVE_NESTED_DIR:-}" ]; then
  for f in nested-vmlinux-x86_64 nested-modules-x86_64.ext4 nested-versions-x86_64.json; do
    cp "$NATIVE_NESTED_DIR/$f" "$R/$f"
    NESTED_FILES+=("$f")
  done
fi
(cd "$R" && sha256sum -- briq*-linux-* firecracker-checked-linux-*.tar.gz "${NESTED_FILES[@]}" > SHA256SUMS-x86_64)
# Use the real checked release installation path with this head's binaries.
sudo env BRIQYARD_RELEASE="file://$R" BRIQYARD_POOL_FILE_GB="${BRIQYARD_POOL_FILE_GB:-40}" BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
  BRIQYARD_RUNTIME_CLASSES="${NATIVE_NESTED_DIR:+nested}" bash hack/bootstrap-host.sh
sudo env NATIVE_RESUSPEND_DIFF="${NATIVE_RESUSPEND_DIFF:-false}" python3 - <<'PY'
import os
from pathlib import Path
import yaml
p=Path('/etc/briqyard/config.yaml')
c=yaml.safe_load(p.read_text())
c['backup']={'store':'file:///var/lib/briqyard/backups'}
c['network']['host_ports']=[9443]
c['network']['policy_forks']=True
c['ingress'].update(tcp_ports='30000-32767', http='127.0.0.1:8080', advertise='127.0.0.1')
c['registry_mirrors']={'docker.io':'http://127.0.0.1:7440'}
c['capacity']={'memory_mb':12288,'vcpus':24}
# The suites fill the host and expect memory_pressure, which the default (100) never raises.
c.setdefault('conditions',{})['memory_pct']=95
if os.environ['NATIVE_RESUSPEND_DIFF'] == 'true':
    c['resuspend_diff'] = True
    c['balloon'] = {'enabled': False}
p.write_text(yaml.safe_dump(c,sort_keys=False).replace('  host_ports:\n  - 9443\n', '  host_ports: [9443]\n'))
PY
cat > "$RUNNER_TEMP/native-fleet.yaml" <<'YAML'
listen: 127.0.0.1:7430
tls: off
state_dir: /var/lib/briqyard-fleet
hosts:
  - id: local
    url: http://127.0.0.1:7420
    region: dev
placement:
  fill_ceiling: 0.85
  down_after_sec: 60
  policy_forks: true
YAML
sudo systemctl stop briqyardd
sudo systemctl start ssh
sudo env FLEET_CONFIG="$RUNNER_TEMP/native-fleet.yaml" bash "$HARNESS/install-dev.sh" "$TARGET" "$R/$B" "$BSHA" "$PWD"
for _ in $(seq 1 60); do
  briqyard status >/dev/null 2>&1 && curl -fsS http://127.0.0.1:7430/v1/hosts | jq -e 'length == 1 and all(.state == "ready")' >/dev/null && exit 0
  sleep 1
done
echo 'native daemons did not become ready' >&2
exit 1
