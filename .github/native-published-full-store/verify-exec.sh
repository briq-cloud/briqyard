#!/usr/bin/env bash
set -euo pipefail
assets=${QUAL_ASSETS:?}
daemon_pid=$(systemctl show --value --property=MainPID briqyardd)
[[ "$daemon_pid" =~ ^[1-9][0-9]*$ && ${1:-} =~ ^[1-9][0-9]*$ ]]
[[ $(command -v briqyard) == /usr/local/bin/briqyard ]]
sudo cmp -s "$assets/briqyardd-linux-x86_64" "/proc/$daemon_pid/exe"
sudo cmp -s "$assets/briqyard-fleet-linux-x86_64" "/proc/$1/exe"
cmp -s "$assets/briqyard-linux-x86_64" /usr/local/bin/briqyard
init=$(sha256sum "$assets/briqyard-init-linux-x86_64" | cut -d' ' -f1)
for machine in "${@:2}"; do
  [[ $(briqyard machine exec "$machine" -- sha256sum /proc/1/exe | cut -d' ' -f1) == "$init" ]]
done
