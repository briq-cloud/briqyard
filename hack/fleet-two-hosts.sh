#!/usr/bin/env bash
# Checks a fleet ($BRIQYARD_URL, default http://127.0.0.1:7430, with $BRIQYARD_TOKEN) that
# fronts at least two ready hosts: namespaces
# land on different hosts, every call is forwarded to the right one, a host that stops
# answering is marked down and its namespace's calls fail cleanly while the other goes on.
# With SECOND_HOST_SH (a root shell on the second host), its pool is locked while it is down,
# as a reboot leaves it, and must come back with its key from the fleet (ADR 0026); and a
# backup there is ciphertext and restores through the fleet (ADR 0035).
#   SECOND_HOST_STOP="limactl shell fc2 sudo systemctl stop briqyardd" \
#   SECOND_HOST_START="limactl shell fc2 sudo systemctl start briqyardd" \
#   SECOND_HOST_SH="limactl shell fc2 sudo" bash hack/fleet-two-hosts.sh
# A section whose variable is not set is left out and named in the summary; the run then ends with
# a non-zero status (ALLOW_SKIPPED=1 accepts it).
set -euo pipefail
export BRIQYARD_URL=${BRIQYARD_URL:-http://127.0.0.1:7430}
T=two-hosts
pass=0; fail=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { fail=$((fail+1)); echo "  FAIL $1"; }
check(){ if eval "$2"; then ok "$1"; else bad "$1"; fi; }
. "$(dirname "${BASH_SOURCE[0]}")/suite-end.sh"
require_enrollment_cleanup
auth=(); [ -n "${BRIQYARD_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $BRIQYARD_TOKEN")
hosts() { curl -fsS ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/hosts"; }
# A machine listing with the status line, the headers and the body (ADR 0114).
partial_ls() { curl -sS -i ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/machines?$1"; }
CONF2=/etc/briqyard/config.yaml
# A script run on the second host as root with `ask_key BODY` (a POST /v1/hosts/key to the
# fleet in its config, with its token) and `$adv` (its advertised URL); stdin and arguments
# passed on.
as_second() {
  $SECOND_HOST_SH bash -c 'c='"$CONF2"'
    tok=$(sed -n "s/^token: *\"\{0,1\}\([^\"]*\)\"\{0,1\}$/\1/p" $c); adv=$(sed -n "s/^  advertise: //p" $c)
    fleet=$(sed -n "/^fleet:/,/^[^ ]/s/^  url: //p" $c)
    ask_key() { curl -fsS -X POST -H "Authorization: Bearer $tok" -H "Content-Type: application/json" -d "$1" "$fleet/v1/hosts/key"; }
    '"$1" _ "${@:2}"
}
# Run on any exit, a failed check, Ctrl-C or a kill included: the second host is started again
# when the run stopped it, what it made is destroyed, the second host's config put back.
STOPPED=; DRAINED=
cleanup() {
  local rc=$?
  # Every step best-effort: one that fails leaves the others to run and the exit status as it was.
  set +e
  [ -z "$DRAINED" ] || briqyard host undrain "$DRAINED" >/dev/null 2>&1 || true
  if [ -n "$STOPPED" ]; then
    eval "$SECOND_HOST_START" || true
    for i in $(seq 1 45); do [ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = ready ] && break; sleep 2; done
  fi
  for t in "$T-a" "$T-b" "$T-fork" "$T-pf" "$T-p1" "$T-p2" "$T-p3"; do
    for id in $(briqyard machine ls --namespace "$t" 2>/dev/null | awk 'NR>1{print $1}'); do briqyard machine destroy "$id" >/dev/null 2>&1 || true; done
    briqyard namespace rm "$t" >/dev/null 2>&1 || true
  done
  # The second host as it was, when the backup section gave it a store for the run.
  if [ -n "${SECOND_HOST_SH:-}" ] && $SECOND_HOST_SH test -f "$CONF2.two-hosts"; then
    $SECOND_HOST_SH sh -c "mv $CONF2.two-hosts $CONF2 && rm -rf /var/lib/briqyard/backups && systemctl restart briqyardd" || true
    for i in $(seq 1 45); do [ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = ready ] && break; sleep 2; done
  fi
  suite_early_end "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP

echo "== two hosts"
for i in $(seq 1 30); do [ "$(hosts | jq '[.[] | select(.state == "ready" and .capacity.memory_mb > 0)] | length')" -ge 2 ] && break; sleep 2; done
check "two ready hosts" '[ "$(hosts | jq "[.[] | select(.state == \"ready\")] | length")" -ge 2 ]'
hosts | jq -r '.[] | "       \(.id)\t\(.state)\t\(.used.memory_mb)/\(.capacity.memory_mb) MB\t\(.url)"'

echo "== placement"
# Placement picks the host with the lowest memory share (used/capacity, ADR 0132). The first
# namespace's machine takes enough of that host that its share passes the other host's, so the
# second namespace lands on the other one (a guest that touches little of it costs little;
# Firecracker maps pages as they are used).
BIG=$(hosts | jq '[.[] | select(.state == "ready" and .capacity.memory_mb > 0)] | sort_by(.used.memory_mb / .capacity.memory_mb)
  | (.[1].used.memory_mb * .[0].capacity.memory_mb / .[1].capacity.memory_mb | ceil) - .[0].used.memory_mb + 512')
[ "$BIG" -lt 256 ] && BIG=256
echo "       first machine asks ${BIG} MB so that the second namespace lands elsewhere"
A=$(briqyard machine run --image alpine:3.20 --name a --namespace "$T-a" --memory "$BIG" -- sleep 3600 | jq -r .id)
HA=$(briqyard machine get "$A" | jq -r .host)
B=$(briqyard machine run --image alpine:3.20 --name b --namespace "$T-b" --memory 256 -- sleep 3600 | jq -r .id)
HB=$(briqyard machine get "$B" | jq -r .host)
echo "       a on $HA, b on $HB"
check "namespaces on different hosts" '[ "$HA" != "$HB" ] && [ -n "$HA" ] && [ -n "$HB" ]'
check "exec forwarded to a"  '[ "$(briqyard machine exec "$A" -- hostname)" = a ]'
check "exec forwarded to b"  '[ "$(briqyard machine exec "$B" -- hostname)" = b ]'
A2=$(briqyard machine run --image alpine:3.20 --name a2 --namespace "$T-a" --memory 256 -- sleep 3600 | jq -r .id)
check "a namespace stays on its host" '[ "$(briqyard machine get "$A2" | jq -r .host)" = "$HA" ]'
check "a2 reaches a by name"  'briqyard machine exec "$A2" -- ping -c1 -W2 a.internal >/dev/null'
check "machines listed with hosts" '[ "$(briqyard machine ls | awk "NR>1" | wc -l | tr -d " ")" -ge 3 ]'

if [ -n "${SECOND_HOST_STOP:-}" ]; then
  echo "== a host goes silent"
  # Whichever host holds b is the one we stop: the variables name the second host's commands,
  # so the caller makes sure b landed there (two equal hosts: b is on the second one).
  STOPPED=1
  eval "$SECOND_HOST_STOP"
  for i in $(seq 1 45); do [ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = down ] && break; sleep 2; done
  check "host marked down"      '[ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = down ]'
  check "b fails cleanly"       '! briqyard machine exec "$B" -- hostname >/dev/null 2>&1'
  check "a still answers"       '[ "$(briqyard machine exec "$A" -- hostname)" = a ]'
  # A listing is never partial by default: the down host's namespace and the fleet-wide list refuse.
  check "listing b's namespace refuses" '! briqyard machine ls --namespace "$T-b" >/dev/null 2>&1'
  check "listing everything refuses" '! briqyard machine ls >/dev/null 2>&1'
  check "listing a's namespace works"   'briqyard machine ls --namespace "$T-a" | grep -q "$A"'
  # Unless the caller asks for a partial one: the down host is skipped and named.
  check "partial listing of b's namespace is empty and names the host" 'out=$(partial_ls "namespace=$T-b&partial=true" | tr -d "\r"); echo "$out" | head -1 | grep -q " 200" && echo "$out" | grep -qi "^x-briqyard-unanswered-hosts: $HB\$" && [ "$(echo "$out" | tail -1)" = "[]" ]'
  check "partial listing of everything has a and names the host" 'out=$(partial_ls "partial=true" | tr -d "\r"); echo "$out" | head -1 | grep -q " 200" && echo "$out" | grep -qi "^x-briqyard-unanswered-hosts: $HB\$" && echo "$out" | tail -1 | grep -q "$A"'
  check "partial listing of a's namespace names no host" 'out=$(partial_ls "namespace=$T-a&partial=true" | tr -d "\r"); echo "$out" | head -1 | grep -q " 200" && ! echo "$out" | grep -qi "^x-briqyard-unanswered-hosts:"'
  check "no placement on a down host" '[ "$(briqyard machine run --image alpine:3.20 --name c --namespace "$T-b" --memory 256 -- true 2>&1 | grep -c "no host\|down\|unavailable")" -ge 1 ]'
  if [ -n "${SECOND_HOST_SH:-}" ]; then
    # Its pool's filesystems unmounted and its key unloaded: what a reboot leaves.
    on_second() { $SECOND_HOST_SH sh -c "$1"; }
    on_second 'zfs list -H -o name,mounted -t filesystem -r byard | awk '"'"'$2 == "yes" { print $1 }'"'"' | tac | xargs -r -n1 zfs unmount && zfs unload-key byard'
    check "its pool locked"       '[ "$(on_second "zfs get -H -o value keystatus byard")" = unavailable ]'
    started=$(on_second "date +%s")
  fi
  eval "$SECOND_HOST_START"
  STOPPED=
  for i in $(seq 1 45); do [ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = ready ] && break; sleep 2; done
  check "host back"             '[ "$(hosts | jq -r ".[] | select(.id == \"$HB\") | .state")" = ready ]'
  if [ -n "${SECOND_HOST_SH:-}" ]; then
    check "with its pool encrypted and unlocked" '[ "$(on_second "zfs get -H -o value encryption,keystatus byard" | tr "\n" " ")" = "aes-256-gcm available " ]'
    check "by the fleet's key"    'on_second "journalctl -u briqyardd --since @$started -o cat" | grep "pool key loaded" | grep -q "\"from\":\"fleet\""'
    # The key, asked of the fleet as the host does, from the host (the fleet checks a host's
    # calls by its address): nowhere on its disk or in its log, in none of the fleet's answers
    # but this one. Only counts leave the host.
    seen=$(hosts | as_second 'list=$(cat); key=$(ask_key "{\"url\": \"$adv\"}" | jq -r .key)
      echo "${#key} $(grep -rlsF -D skip "$key" /etc/briqyard /var/lib/briqyard --exclude=pool.img | wc -l) $(journalctl -u briqyardd -b -o cat | grep -cF "$key") $(echo "$list" | grep -cF "$key")"')
    check "its key on none of its files nor in its log" '[ "$(echo "$seen" | cut -d" " -f1-3)" = "64 0 0" ]'
    check "nor in the fleet host list" '[ "$(echo "$seen" | cut -d" " -f4)" = 0 ]'
  fi
  for i in $(seq 1 30); do briqyard machine exec "$B" -- hostname >/dev/null 2>&1 && break; sleep 2; done
  check "b answers again"       '[ "$(briqyard machine exec "$B" -- hostname)" = b ]'
else
  skip "a host goes silent (SECOND_HOST_STOP and SECOND_HOST_START are not set)"
fi
if [ -n "${SECOND_HOST_SH:-}" ]; then
  echo "== a backup on the second host: ciphertext, restored through the fleet (ADR 0035)"
  # The second host's key comes from the fleet, so its restore asks the fleet for the key of
  # the backup's id. Without a store it gets a directory for the run (put back at the end).
  on_second() { $SECOND_HOST_SH sh -c "$1"; }
  if ! on_second "grep -q '^backup:' $CONF2"; then
    on_second "cp $CONF2 $CONF2.two-hosts && printf 'backup:\n  store: file:///var/lib/briqyard/backups\n' >> $CONF2 && systemctl restart briqyardd"
    for i in $(seq 1 45); do briqyard machine exec "$B" -- hostname >/dev/null 2>&1 && break; sleep 2; done
  fi
  STORE2=$(on_second "sed -n 's|^  store: file://||p' $CONF2")
  # Random text lz4 cannot shrink, so only encryption can hide it (as in hack/e2e.sh).
  briqyard machine exec "$B" -- sh -c "head -c 98304 /dev/urandom | base64 -w 0 > /root/mark; sync" >/dev/null
  MARK=$(briqyard machine exec "$B" -- head -c 48 /root/mark)
  BK=$(briqyard machine backup "$B" | jq -r .id)
  check "backed up with its key's id" '[ "$(briqyard machine backups "$B" | jq -r ".[-1].key_id | length")" = 32 ]'
  if [ -n "$STORE2" ]; then
    check "its stream holds no plaintext" 'on_second "test -s $STORE2/backups/$B/root/$BK.zfs && ! grep -qaF -- $MARK $STORE2/backups/$B/root/$BK.zfs"'
  else
    skip "its stream holds no plaintext (the store is not a directory the host can read)"
  fi
  RB=$(briqyard machine restore --from "$B" --backup "$BK" --namespace "$T-b" --name b-back | jq -r .id)
  for i in $(seq 1 45); do [ "$(briqyard machine get "$RB" | jq -r .state)" = running ] && break; sleep 2; done
  check "restored through the fleet, on the second host" '[ "$(briqyard machine get "$RB" | jq -r .host)" = "$HB" ] && [ "$(briqyard machine exec "$RB" -- head -c 48 /root/mark)" = "$MARK" ]'
  check "its disk on the host's pool key" '[ "$(on_second "zfs get -H -o value encryptionroot byard/m/$RB/root")" = byard ]'
  # Its own key by the backup's id, asked from the host with no restore forwarded: served,
  # as without the id (ADR 0045). Another host's needs a restore the fleet forwarded (the
  # fleet's unit tests).
  KID=$(briqyard machine backups "$B" | jq -r '.[-1].key_id')
  own=$(as_second 'ask_key "{\"url\": \"$adv\", \"key_id\": \"$1\"}" | jq -r ".key | length"' "$KID")
  check "its own key served by its id outside a restore" '[ "$own" = 64 ]'
  briqyard machine destroy "$RB" >/dev/null
  briqyard backup rm "$B" "$BK" >/dev/null
else
  skip "the second host: its pool locked while down, its key from the fleet, a backup there (SECOND_HOST_SH is not set)"
fi
# A2, not A: A asks for enough memory to push the second namespace to the other host, and a
# fork asks for as much again on the same host.
echo "== a fork across hosts, a move into a namespace on the other host (ADR 0056)"
out=$(briqyard machine fork "$A2" --namespace "$T-b" 2>&1 || true)
check "a fork into a namespace of another host is refused" 'echo "$out" | grep -q "source.s host"'
FN=$(briqyard machine fork "$A2" --name afork --namespace "$T-fork" | jq -r .id)
check "a fork into a new namespace lands on its source's host" '[ "$(briqyard machine get "$FN" | jq -r .host)" = "$HA" ] && [ "$(briqyard namespace get "$T-fork" | jq -r .machines)" = 1 ]'
# A move across hosts is not supported yet: refused before anything happens, naming both hosts.
out=$(briqyard machine move "$A2" --namespace "$T-b" 2>&1 || true)
check "a move into a namespace on the other host is refused, the machine untouched" 'echo "$out" | grep -q "not supported yet" && echo "$out" | grep -q "$HB" && [ "$(briqyard machine get "$A2" | jq -r "[.state, .host, .namespace] | join(\" \")")" = "running $HA $T-a" ]'
echo "== a policy fork's gateway: its source's host or none (ADR 0176)"
# Both hosts and the fleet have policy forks on. The fleet refuses before any host is asked to
# make the gateway, so no policy gateway image is needed: the source's host draining refuses it,
# and the other host, ready and with room, gets nothing.
PFD=sha256:$(printf '%064d' 0 | tr 0 a)
DRAINED=$HA; briqyard host drain "$HA" >/dev/null
out=$(briqyard namespace gateway set "$T-pf" --image alpine:3.20 --port 3128 --policy-digest "$PFD" --source-machine "$A2" 2>&1 || true)
briqyard host undrain "$HA" >/dev/null; DRAINED=
echo "       $(echo "$out" | tail -1 | cut -c1-200)"
check "the source's host draining: the gateway is refused, the host named" 'echo "$out" | grep -q "host $HA does not take new namespaces"'
check "and nothing is placed on the other host" '[ "$(curl -s -o /dev/null -w "%{http_code}" ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/namespaces/$T-pf")" = 404 ]'
# The two regions are the ones the hosts hold unless the caller names others: a and b are on
# different hosts, and a harness that gives those hosts distinct regions needs to set nothing.
region_of() { hosts | jq -r ".[] | select(.id == \"$1\") | .region"; }
REGION_A=${REGION_A:-$(region_of "$HA")}
REGION_B=${REGION_B:-$(region_of "$HB")}
if [ -n "$REGION_A" ] && [ -n "$REGION_B" ] && [ "$REGION_A" != "$REGION_B" ]; then
  echo "== placement admission across two regions (ADR 0128)"
  adm()  { curl -sS -X "$1" ${auth[@]+"${auth[@]}"} -H 'Content-Type: application/json' -w '\n%{http_code}' "$BRIQYARD_URL/v1/namespaces/$2/admissions/$3" ${4:+-d "$4"}; }
  code() { tail -n1; }
  body() { sed '$d'; }
  REQS='[{"role":"consumer","size":{"vcpus":1,"memory_mb":256}}]'
  AB="{\"regions\":[\"$REGION_A\",\"$REGION_B\"],\"requirements\":$REQS}"
  BA="{\"regions\":[\"$REGION_B\",\"$REGION_A\"],\"requirements\":$REQS}"
  check "the fleet says it answers admissions" '[ "$(curl -fsS ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/status" | jq -r .placement_admission_v1)" = true ]'
  check "the fleet says it accepts spill_when_busy" '[ "$(curl -fsS ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/status" | jq -r .placement_spill_v1)" = true ]'
  out=$(adm PUT "$T-p1" req-p1 "$AB"); D1=$(echo "$out" | body)
  echo "       p1 admission: $(echo "$out" | code) $(echo "$D1" | tr -d '\n' | cut -c1-300)"
  check "the preferred region is placed first, on a host of it" '[ "$(echo "$out" | code)" = 200 ] && [ "$(echo "$D1" | jq -r .region)" = "$REGION_A" ] && [ "$(region_of "$(echo "$D1" | jq -r .host)")" = "$REGION_A" ]'
  out=$(adm PUT "$T-p2" req-p2 "$BA")
  echo "       p2 admission: $(echo "$out" | code) $(echo "$out" | body | tr -d '\n' | cut -c1-300)"
  check "another namespace prefers the other region" '[ "$(echo "$out" | code)" = 200 ] && [ "$(echo "$out" | body | jq -r .region)" = "$REGION_B" ]'
  check "the same id and body answer the same decision" '[ "$(adm PUT "$T-p1" req-p1 "$AB" | body | jq -S -c .)" = "$(echo "$D1" | jq -S -c .)" ]'
  check "the same id and another body is refused" '[ "$(adm PUT "$T-p1" req-p1 "$BA" | code)" = 409 ]'
  out=$(adm PUT "$T-p3" req-p3 "{\"regions\":[\"no-such-region\",\"$REGION_A\"],\"requirements\":$REQS}")
  check "a first region no host serves is refused, nothing stored" '[ "$(echo "$out" | code)" != 200 ] && [ "$(curl -s -o /dev/null -w "%{http_code}" ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/namespaces/$T-p3")" = 404 ]'
  # An idle fleet keeps the preferred region for a request that accepts a spill (ADR 0130).
  out=$(adm PUT "$T-p4" req-p4 "{\"regions\":[\"$REGION_A\",\"$REGION_B\"],\"requirements\":$REQS,\"spill_when_busy\":true}")
  check "an idle fleet places a spill_when_busy request in the first region" '[ "$(echo "$out" | code)" = 200 ] && [ "$(echo "$out" | body | jq -r .region)" = "$REGION_A" ]'
  adm DELETE "$T-p4" req-p4 >/dev/null || true
  # The create under the decision goes to the decision's host.
  P1=$(curl -fsS -X POST ${auth[@]+"${auth[@]}"} -H 'Content-Type: application/json' -H 'x-briqyard-placement-request-id: req-p1' "$BRIQYARD_URL/v1/machines" \
    -d "{\"namespace\":\"$T-p1\",\"name\":\"p\",\"image\":\"alpine:3.20\",\"cmd\":[\"sleep\",\"3600\"],\"size\":{\"vcpus\":1,\"memory_mb\":256},\"region\":\"$REGION_A\"}" | jq -r .id || true)
  check "the create goes to the host of the decision" '[ "$(briqyard machine get "$P1" | jq -r .host)" = "$(echo "$D1" | jq -r .host)" ]'
  check "an admission cannot be cancelled once dispatched" '[ "$(adm DELETE "$T-p1" req-p1 | code)" = 409 ]'
  check "an unused one can be cancelled" '[ "$(adm DELETE "$T-p2" req-p2 | code)" = 204 ]'
  briqyard machine destroy "$P1" >/dev/null || true
else
  skip "placement admission across two regions (the two hosts are not in two distinct regions; set REGION_A and REGION_B)"
fi
suite_summary
