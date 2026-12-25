#!/usr/bin/env bash
compatible_install() {
  local release=$1 installer=$2 log=$3
  timeout 240 sudo env BRIQYARD_RELEASE="file://$release" BRIQYARD_RUNTIME_CLASSES="$COMPAT_CLASSES" \
    BRIQYARD_POOL_FILE_GB=40 BRIQYARD_ARC_GB=1 LISTEN=127.0.0.1:7420 \
    bash "$installer" > "$log" 2>&1
}

compatible_release() {
  local head=$1 alt=$2 asset
  local assets=(
    briqyardd-linux-x86_64 briqyard-linux-x86_64 briqyard-fleet-linux-x86_64
    briqyard-init-linux-x86_64 firecracker-checked-linux-x86_64.tar.gz
  )
  case "$COMPAT_CLASSES" in
    '') ;;
    nested) assets+=(nested-vmlinux-x86_64 nested-modules-x86_64.ext4 nested-versions-x86_64.json) ;;
    *) return 1 ;;
  esac
  mkdir "$alt"
  for asset in "${assets[@]}"; do
    if [ "$asset" = briqyardd-linux-x86_64 ]; then
      cp "$head/$asset" "$alt/$asset"
      printf '\nDisposable compatible reader artifact\n' >> "$alt/$asset"
    else
      ln -s "$head/$asset" "$alt/$asset"
    fi
  done
  chmod 0755 "$alt/briqyardd-linux-x86_64"
  (cd "$alt" && sha256sum "${assets[@]}" > SHA256SUMS-x86_64)
  [ "$(timeout 5 "$alt/briqyardd-linux-x86_64" stopped-move-rollback-capability)" = stopped-move-rollback-v1 ]
}

compatible_inject_failure() {
  python3 - "$1" "$2" <<'PY'
from pathlib import Path
import sys

source, output = map(Path, sys.argv[1:])
text = source.read_text()
handover = "  systemctl kill --kill-whom=main --signal=SIGUSR2 briqyardd\n"
if text.count(handover) != 1:
    raise SystemExit("disposable fixture could not identify the activation boundary")
failure = """\
  [ "$activation_pending" = 1 ] && [ "$rollback_ready" = 1 ] || exit 74
  echo "$daemon_sha  $binary_dir/briqyardd" | sha256sum -c --quiet - || exit 74
  echo "Disposable fixture reached failed activation"
  exit 73
"""
output.write_text(text.replace(handover, failure))
PY
}

compatible_live_artifact() {
  local pid=$1 expected=$2
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] \
    && [ "$(sudo sha256sum "/proc/$pid/exe" | cut -d ' ' -f1)" = "$expected" ]
}

compatible_probe_allocations() {
  local old_port=$1 old_subnet=$2 expected=$3 ep ep_id port subnet
  ep=$(direct_briqyard endpoint add "$ORDINARY" 8094)
  ep_id=$(jq -er '.id | select(test("^ep_[a-z0-9_-]{1,61}$"))' <<<"$ep")
  port=$(jq -er '.host_port | numbers' <<<"$ep")
  direct_briqyard endpoint rm "$ep_id"
  direct_briqyard namespace quota "$COMPAT_PROBE_NS" --machines 1 >/dev/null
  subnet=$(direct_briqyard namespace get "$COMPAT_PROBE_NS" | jq -er '.subnet | strings')
  direct_briqyard namespace rm "$COMPAT_PROBE_NS"
  case "$expected" in
    free) [ "$port" = "$old_port" ] && [ "$subnet" = "$old_subnet" ] ;;
    held) [ "$port" != "$old_port" ] && [ "$subnet" != "$old_subnet" ] ;;
    *) return 1 ;;
  esac
}

compatible_address_controls() {
  local machine=$1 held_port=$2 label=$3 held_host=$4 held_subnet=$5 backed_version=$6 code
  BRIQYARD_URL=http://127.0.0.1:7420 timeout 60 briqyard machine wait --for ready "$ORDINARY" >/dev/null
  [ "$(command curl --noproxy '*' -fsS --max-time 5 "http://127.0.0.1:$HELD_PORT/")" = stopped-move-reader ]
  start_is_fenced "http://127.0.0.1:7420/v1/machines/$machine/start"
  start_is_fenced "http://127.0.0.1:7420/v1/machines/$M/start"
  sudo jq -e --argjson version "$backed_version" \
    '.state == "stopped" and .pid == 0 and .stopped_reason == "host" and .version == $version' \
    "$MACHINE_DIR/$M.json" >/dev/null
  [ "$(sudo zfs get -H -o value guid "$POOL/m/$M/root" "$POOL/m/$M/data")" = "$source_guids" ]
  curl -fsS http://127.0.0.1:7420/v1/status | jq -e '
    .stopped_move_address_holds | .tcp_ports.held == 1 and .http_labels.held == 1 and .subnets.held == 2
  ' >/dev/null
  compatible_probe_allocations "$held_port" "$held_subnet" held
  code=$(jq -nc --arg host "$label" '{port:8094,protocol:"http",host:$host}' \
    | curl -sS -o "$WORK/response.json" -w '%{http_code}' -H 'Content-Type: application/json' -d @- \
      "http://127.0.0.1:7420/v1/machines/$ORDINARY/endpoints")
  [ "$code" = 400 ]
  jq -e --arg reason "invalid request: host $held_host is taken" \
    '.code == "invalid" and .error == $reason' "$WORK/response.json" >/dev/null
}

compatible_address_rows() {
  local tcp_id=$1 http_id=$2 subnet=$3 port=$4
  sudo jq -en \
    --slurpfile ns "$STORE/tenants/$COMPAT_NS.json" \
    --slurpfile tcp "$STORE/endpoints/$tcp_id.json" \
    --slurpfile http "$STORE/endpoints/$http_id.json" \
    --arg cidr "$subnet" --arg addr "127.0.0.1:$port" '
    {
      subnet:{index:$ns[0].subnet_index,cidr:$cidr,created_at:$ns[0].created_at},
      endpoints:[
        ($tcp[0] | {id,created_at,guest_port:.port,delivery:{tcp:$addr}}),
        ($http[0] | {id,created_at,guest_port:.port,delivery:{http:.host}})
      ]
    }'
}

compatible_reader_cycle() {
  local head=$1 alt="$WORK/compatible-release" fixture="$WORK/fail-activate.sh" tcp http id version
  local tcp_id http_id port label host subnet before active restored head_sha alt_sha row backed_version rc=0
  COMPAT_CLASSES=$2
  phase=compatible-release
  compatible_release "$head" "$alt"
  compatible_inject_failure "$HARNESS/bootstrap-host.sh" "$fixture"
  head_sha=$(sha256sum "$head/briqyardd-linux-x86_64" | cut -d ' ' -f1)
  alt_sha=$(sha256sum "$alt/briqyardd-linux-x86_64" | cut -d ' ' -f1)
  [ "$head_sha" != "$alt_sha" ]
  before=$(sudo systemctl show -p MainPID --value briqyardd)
  compatible_live_artifact "$before" "$head_sha"
  phase=compatible-install-predecessor
  COMPAT_RESTORE=$head
  compatible_install "$alt" "$HARNESS/bootstrap-host.sh" "$WORK/compatible-predecessor.log"
  wait_daemon
  active=$(sudo systemctl show -p MainPID --value briqyardd)
  [ "$active" != "$before" ]
  compatible_live_artifact "$active" "$alt_sha"

  phase=compatible-source-reservations
  COMPAT_NS="$T-compat-source"
  COMPAT_PROBE_NS="$T-compat-probe"
  label="$T-compat-held"
  COMPAT_SOURCE=$(direct_briqyard machine run --name old-addresses --namespace "$COMPAT_NS" \
    --image alpine:3.20 --memory 128 --sleep never -- sleep 3600 | machine_id)
  id=$COMPAT_SOURCE
  BRIQYARD_URL=http://127.0.0.1:7420 timeout 60 briqyard machine wait --for running "$id" >/dev/null
  tcp=$(direct_briqyard endpoint add "$id" 8080)
  http=$(direct_briqyard endpoint add --http --host "$label" "$id" 8080)
  direct_briqyard machine stop "$id" >/dev/null
  BRIQYARD_URL=http://127.0.0.1:7420 wait_stopped "$id"
  version=$(direct_briqyard machine get "$id" | jq -er '.version | numbers')
  tcp_id=$(jq -er '.id | select(test("^ep_[a-z0-9_-]{1,61}$"))' <<<"$tcp")
  http_id=$(jq -er '.id | select(test("^ep_[a-z0-9_-]{1,61}$"))' <<<"$http")
  port=$(jq -er '.host_port | numbers' <<<"$tcp")
  host=$(jq -er '.host | strings' <<<"$http")
  subnet=$(direct_briqyard namespace get "$COMPAT_NS" | jq -er '.subnet | strings')
  phase=compatible-read-source-rows
  compatible_address_rows "$tcp_id" "$http_id" "$subnet" "$port" \
    > "$WORK/compatible-addresses.json"
  phase=compatible-remove-source-rows
  direct_briqyard machine destroy "$id" >/dev/null
  COMPAT_SOURCE=
  timeout 60 env BRIQYARD_URL=http://127.0.0.1:7420 briqyard namespace rm "$COMPAT_NS"
  for row in "machines/$id" "endpoints/$tcp_id" "endpoints/$http_id" "tenants/$COMPAT_NS"; do
    sudo test ! -e "$STORE/$row.json"
  done
  phase=compatible-baseline-reuse
  compatible_probe_allocations "$port" "$subnet" free
  phase=compatible-install-holds
  direct_briqyard machine stop "$M" >/dev/null
  BRIQYARD_URL=http://127.0.0.1:7420 wait_stopped "$M"
  backed_version=$(direct_briqyard machine get "$M" | jq -er '.version | numbers')
  sudo cp "$MACHINE_DIR/$M.json" "$WORK/compat-backed-original.json"
  SOURCE_RECORD="$WORK/compat-backed-original.json"
  FLEET_TOUCHED=1
  DAEMON_TOUCHED=1
  sudo systemctl stop briqyard-fleet
  sudo systemctl stop briqyardd
  sudo jq '.stopped_reason = "host"' "$SOURCE_RECORD" > "$WORK/compat-backed-host.json"
  sudo install -m 0600 "$WORK/compat-backed-host.json" "$MACHINE_DIR/$M.json"
  write_record "$M" "$T-compat-backed" "$M_NS" "$backed_version" local reader_remote source_fenced
  write_record "$id" "$T-compat" "$COMPAT_NS" "$version" local reader_remote source_retired "" "$tcp_id" "$http_id"
  jq --slurpfile move "$WORK/$id.json" \
    '. + ($move[0] | {format,identity,daemon}) + {disposition:"published"}' \
    "$WORK/compatible-addresses.json" > "$WORK/compatible-hold.json"
  HOLD_IDS="$HOLD_IDS $id"
  sudo install -m 0600 "$WORK/compatible-hold.json" "$STORE/stopped-move-address-holds/$id.json"
  sudo sync "$MACHINE_DIR/$M.json" "$STORE/stopped-moves" \
    "$STORE/stopped-move-address-holds/$id.json" "$STORE/stopped-move-address-holds"
  sudo systemctl start briqyardd
  wait_daemon
  direct_briqyard machine start "$ORDINARY" >/dev/null
  phase=compatible-first-reader
  active=$(sudo systemctl show -p MainPID --value briqyardd)
  compatible_live_artifact "$active" "$alt_sha"
  compatible_address_controls "$id" "$port" "$label" "$host" "$subnet" "$backed_version"

  phase=compatible-upgrade
  before=$active
  compatible_install "$head" "$HARNESS/bootstrap-host.sh" "$WORK/compatible-upgrade.log"
  wait_daemon
  active=$(sudo systemctl show -p MainPID --value briqyardd)
  [ "$active" != "$before" ]
  compatible_live_artifact "$active" "$head_sha"
  compatible_address_controls "$id" "$port" "$label" "$host" "$subnet" "$backed_version"

  phase=compatible-automatic-fallback
  sudo sha256sum /usr/local/bin/briqyard{,d,-fleet} /etc/briqyard/config.yaml > "$WORK/compatible-installed.sums"
  compatible_install "$alt" "$fixture" "$WORK/compatible-fallback.log" || rc=$?
  [ "$rc" = 73 ]
  grep -qxF 'Disposable fixture reached failed activation' "$WORK/compatible-fallback.log"
  grep -q '^   activation failed; previous executables and configuration restored (' "$WORK/compatible-fallback.log"
  sudo sha256sum -c --quiet "$WORK/compatible-installed.sums"
  [ "$(sudo systemctl show -p MainPID --value briqyardd)" = "$active" ]
  compatible_address_controls "$id" "$port" "$label" "$host" "$subnet" "$backed_version"

  phase=compatible-restored-process
  sudo systemctl restart briqyardd
  wait_daemon
  direct_briqyard machine start "$ORDINARY" >/dev/null
  restored=$(sudo systemctl show -p MainPID --value briqyardd)
  [ "$restored" != "$active" ]
  compatible_live_artifact "$restored" "$head_sha"
  compatible_address_controls "$id" "$port" "$label" "$host" "$subnet" "$backed_version"
  sudo cmp -s "$WORK/compatible-hold.json" "$STORE/stopped-move-address-holds/$id.json"

  COMPAT_RESTORE=
  ok "compatible upgrade and actual automatic fallback preserve exact address holds and ordinary traffic"
}
