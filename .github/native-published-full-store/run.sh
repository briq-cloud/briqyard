#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH="$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${GITHUB_REPOSITORY:-} == briq-cloud/briqyard && ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
   ${GITHUB_REF:-} == refs/heads/main && ${GITHUB_RUN_ATTEMPT:-} == 1 &&
   ${EXPECTED_SHA:-} =~ ^[0-9a-f]{40}$ && ${GITHUB_SHA:-} == "$EXPECTED_SHA" ]]
[[ $(uname -s) == Linux && $(uname -m) == x86_64 && -c /dev/kvm ]]
[[ ! -e /etc/briqyard && ! -e /var/lib/briqyard && ! -e /usr/local/bin/briqyardd ]]
root=$(git rev-parse --show-toplevel)
[[ $(git -C "$root" rev-parse HEAD) == "$EXPECTED_SHA" ]]
lane=$root/.github/native-published-full-store
source=$root/.published-fixture
work=${RUNNER_TEMP:?}/published-full-store
mkdir -m 700 "$work"
assets=$work/assets
mkdir -m 700 "$assets"
export PYTHONDONTWRITEBYTECODE=1
cd "$lane"
mapfile -t pins < <(python3 -c 'from verify import SOURCE, TAG_OBJECT, FIXTURE_SHA, BOOTSTRAP_SHA, PIN; print(SOURCE, TAG_OBJECT, FIXTURE_SHA, BOOTSTRAP_SHA, *PIN, sep="\n")')
[[ ${#pins[@]} == 10 && $(git -C "$source" rev-parse HEAD) == "${pins[0]}" ]]
[[ -z $(git -C "$source" status --porcelain) ]]
printf '%s  %s\n' "${pins[2]}" "$source/hack/scoped-execution-native.sh" "${pins[3]}" "$source/hack/bootstrap-host.sh" | sha256sum -c -
refs=$(git ls-remote https://github.com/briq-cloud/briqyard.git 'refs/tags/v0.2.22' 'refs/tags/v0.2.22^{}')
[[ "$refs" == "$(printf '%s\trefs/tags/v0.2.22\n%s\trefs/tags/v0.2.22^{}' "${pins[1]}" "${pins[0]}")" ]]
for name in "${pins[@]:4}"; do
  curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 150 --max-filesize 134217728 \
    "https://github.com/briq-cloud/briqyard/releases/download/v0.2.22/$name" -o "$assets/$name"
done
python3 "$lane/verify.py" assets "$assets"
chmod a-w "$assets/"*
git -C "$source" apply --check "$lane/full-store.patch"
git -C "$source" apply "$lane/full-store.patch"

sudo apt-get update -qq
sudo apt-get install -y -qq bc jq openssl libssl-dev pkg-config python3-yaml
cd "$source"
export CARGO_TARGET_DIR="$source/target"
cargo build --release --locked -p briqyard-testing --features scoped-native --bin scoped-execution-native
path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
cleanup() {
  local rc=$?
  trap - EXIT
  sudo systemctl stop briqyardd || rc=1
  if [[ $rc != 0 ]]; then rm -f "$work/qualification.json"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
sudo systemctl stop docker.service docker.socket
sudo iptables -P FORWARD ACCEPT
sudo env -i PATH="$path" HOME=/root LISTEN=127.0.0.1:7420 BRIQYARD_RELEASE="file://$assets" \
  BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 bash hack/bootstrap-host.sh

verify_exec=$lane/verify-exec.sh
env -i PATH="$path" HOME="$HOME" RUNNER_ENVIRONMENT=github-hosted CARGO_TARGET_DIR="$source/target" \
  QUAL_ASSETS="$assets" QUAL_WORK="$work" QUAL_VERIFY="$lane/verify.py" QUAL_VERIFY_EXEC="$verify_exec" \
  timeout 15m bash hack/scoped-execution-native.sh full /usr/local/bin/briqyard-fleet

python3 - "$lane" "$work" "$EXPECTED_SHA" "$GITHUB_RUN_ID" <<'PY'
import json
from pathlib import Path
import sys

sys.path.insert(0, sys.argv[1])
from verify import SOURCE, TAG_OBJECT, PIN

work = Path(sys.argv[2])
receipt = json.loads((work / "retirement.json").read_text())
receipt.update(
    scope="published-x86_64-full-store",
    source=SOURCE,
    tag_object=TAG_OBJECT,
    release_id=467846761,
    sha256=PIN,
    harness=sys.argv[3],
    run=sys.argv[4],
    authenticated_grant=True,
    guest_effect_count=1,
    rebuilt_callback_exercised=False,
)
(work / "qualification.json").write_text(json.dumps(receipt, indent=2) + "\n")
PY
