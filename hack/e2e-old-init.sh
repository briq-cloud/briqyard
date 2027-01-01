# Sourced by e2e.sh on the daemon's own host when BRIQYARD_TEST_OLD_INIT names the init of a
# release before `realtime_ns` (v0.2.33 or older). A machine keeps the init on its root disk
# (ADR 0027): the daemon runs with that init while the machine is made, then with its own.

echo "== a machine with an init older than realtime_ns: its clock after a resume (ADR 0217)"
sudo cp -p /etc/briqyard/config.yaml /etc/briqyard/config.yaml.e2e-old-init
sudo install -m 0755 "$BRIQYARD_TEST_OLD_INIT" /var/lib/briqyard/e2e-old-init
sudo sed -i 's|^init:.*|init: /var/lib/briqyard/e2e-old-init|' /etc/briqyard/config.yaml
handover
# An image whose process is not root.
OI=$(briqyard machine run --image nginxinc/nginx-unprivileged:1.28-alpine-slim --name oldinit --namespace "$T" --memory 128 | jq -r .id)
briqyard machine wait "$OI" >/dev/null 2>&1 || true
sudo mv /etc/briqyard/config.yaml.e2e-old-init /etc/briqyard/config.yaml
handover
old_sha=$(sha256sum "$BRIQYARD_TEST_OLD_INIT" | cut -d' ' -f1)
has_old_init() { [ "$(briqyard machine exec "$1" -- sha256sum /.briqyard/init | cut -d' ' -f1)" = "$old_sha" ]; }
# What the last `resumed` event says of the clock.
resumed_clock_set() {
  "${CURL[@]}" -fsS ${auth[@]+"${auth[@]}"} "$BRIQYARD_URL/v1/events?machine=$1" | jq -r '[.events[] | select(.reason == "resumed")] | last | .data.clock_set'
}
# Suspends, stays asleep long enough that a late clock shows, and starts.
nap() { briqyard machine stop --suspend "$1" >/dev/null; sleep 5; briqyard machine start "$1" >/dev/null; }
right() { [ "$(clock_off_ms "$1")" -le 100 ]; }

check "old init: on the machine's root disk" 'has_old_init "$OI"'
check "old init: exec is root, the image's user is not" '[ "$(briqyard machine exec "$OI" -- id -u)" = 0 ] && [ "$(briqyard machine exec "$OI" -- stat -c %u /proc/$(briqyard machine exec "$OI" -- pgrep -o nginx))" = 101 ]'

# Without the program the clock stays late, and the wake goes on all the same.
briqyard machine exec "$OI" -- mount -o remount,noexec /run
nap "$OI"
check "old init, the program refused: the machine wakes" '[ "$(briqyard machine get "$OI" | jq -r .state)" = running ]'
check "old init, the program refused: its clock is late" '[ "$(clock_off_ms "$OI")" -ge 4000 ] && [ "$(resumed_clock_set "$OI")" = false ]'
briqyard machine exec "$OI" -- mount -o remount,exec /run

nap "$OI"
check "old init: the clock within 100 ms after a wake" 'right "$OI" && [ "$(resumed_clock_set "$OI")" = true ]'
check "old init: the program removed itself" 'briqyard machine exec "$OI" -- test ! -e /run/briqyard-clock'

OF=$(briqyard machine fork "$OI" --name oldinit-fork --namespace "$T" | jq -r .id)
briqyard machine wait "$OF" >/dev/null 2>&1 || true
check "old init: a fork has it too" 'has_old_init "$OF"'
nap "$OF"
check "old init: the fork's clock within 100 ms after a wake" 'right "$OF"'
briqyard machine rm "$OF" >/dev/null

# For the log, what the program adds to a wake: against a machine with this release's init.
wake_ms() {
  local i from
  for i in $(seq 1 10); do
    briqyard machine stop --suspend "$1" >/dev/null
    from=${EPOCHREALTIME/[.,]/}
    briqyard machine start "$1" >/dev/null
    echo $(((${EPOCHREALTIME/[.,]/} - from) / 1000))
  done | sort -n | sed -n 5p
}
ON=$(briqyard machine run --image nginxinc/nginx-unprivileged:1.28-alpine-slim --name newinit --namespace "$T" --memory 128 | jq -r .id)
briqyard machine wait "$ON" >/dev/null 2>&1 || true
echo "  wake, median of 10: $(wake_ms "$OI") ms with the old init, $(wake_ms "$ON") ms with this release's"
briqyard machine rm "$ON" >/dev/null

# A host restart: every machine suspended by the stop, resumed by the start.
sudo systemctl stop briqyardd
sleep 5
sudo systemctl start briqyardd
for i in $(seq 1 60); do [ "$(briqyard machine get "$OI" 2>/dev/null | jq -r .state)" = running ] && break; sleep 1; done
check "old init: the clock within 100 ms after a daemon stop and start" 'right "$OI" && [ "$(resumed_clock_set "$OI")" = true ]'

briqyard machine stop "$OI" >/dev/null
sleep 5
briqyard machine start "$OI" >/dev/null
check "old init: the clock within 100 ms after a cold boot" 'has_old_init "$OI" && right "$OI"'
briqyard machine rm "$OI" >/dev/null
