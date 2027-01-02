# Shared by the scripts here. Disposable host only: it hands the daemon over, writes sysfs and
# moves processes into a VMM's cgroup.
set -uo pipefail
D=$(dirname "${BASH_SOURCE[0]}")
SIZE=${SIZE:-12288}
CFG=/etc/briqyard/config.yaml
M='' CG='' dev='' zdev=''
gcc -O2 -static -pthread -o /tmp/fill "$D/fill.c" || exit 1
phase() { echo "== $* $(date +%T)"; }
handover() {
  local old; old=$(systemctl show -p MainPID --value briqyardd)
  sudo systemctl kill --kill-whom=main -s SIGUSR2 briqyardd
  for _ in $(seq 1 90); do
    [ "$(systemctl show -p MainPID --value briqyardd)" != "$old" ] && briqyard status >/dev/null 2>&1 && sleep 2 && return
    sleep 1
  done
  echo 'daemon did not come back' >&2; exit 1
}
swap() { # released|fixed
  local path; path=$(sudo readlink "/proc/$(systemctl show -p MainPID --value briqyardd)/exe")
  path=${path% (deleted)}
  [ -f /tmp/briqyardd.released ] || sudo cp "$path" /tmp/briqyardd.released
  sudo rm -f "$path"; sudo cp "$([ "$1" = fixed ] && echo "$FIXED" || echo /tmp/briqyardd.released)" "$path"; sudo chmod 755 "$path"
  handover
  echo "daemon $1: $(sudo sha256sum "/proc/$(systemctl show -p MainPID --value briqyardd)/exe" | cut -c1-12)"
}
metric() { curl -fsS http://127.0.0.1:7420/metrics | awk -v n="briqyard_disk_cache_$1_total" '$1==n{print $2}'; }
x() { briqyard machine exec --timeout 20m "$M" -- sh -c "$1"; }
kills() { sudo dmesg | grep -c 'oom-kill:' || true; }
new() {
  M=$(briqyard machine run --image debian:trixie-slim --name "t$RANDOM$RANDOM" --namespace measure --memory "$SIZE" --vcpus 8 --volume 150G:/data -- sleep infinity | jq -r .id)
  [ -n "$M" ] && [ "$M" != null ] || { echo 'no machine' >&2; exit 1; }
  briqyard machine exec -i "$M" -- sh -c 'cat > /usr/local/bin/fill && chmod +x /usr/local/bin/fill' < /tmp/fill
  dev=$(x 'findmnt -n -o SOURCE /data' | tr -d '[:space:]')
  CG=$(sudo sh -c 'echo /sys/fs/cgroup/firecracker/m-*')
  sudo test -d "$CG" || { echo "no cgroup: $CG" >&2; exit 1; }
  # Both disks of the one machine there is.
  zdevs=$(ls /dev/zvol/*/m/"$M"/root /dev/zvol/*/m/"$M"/data)
}
gone() { briqyard machine rm "$M" >/dev/null; for _ in $(seq 30); do sudo sh -c 'ls -d /sys/fs/cgroup/firecracker/m-*' >/dev/null 2>&1 || break; sleep 1; done; }
ceiling() { sudo sh -c "echo $(( $1 * 1048576 )) > $CG/memory.max && echo $(( ($1 - 64) * 1048576 )) > $CG/memory.high"; }
hold() { # free MiB left to the guest
  local avail; avail=$(x "awk '\$1==\"MemAvailable:\"{print int(\$2/1024)}' /proc/meminfo" | tr -d '[:space:]')
  x "rm -f /tmp/held; setsid fill hold $(( avail - $1 )) >/tmp/hold.log 2>&1 </dev/null & while [ ! -f /tmp/held ]; do sleep 0.2; done"
}
stat_of() { sudo awk -v k="$1" '$1==k{print $2}' "$CG/memory.stat"; }
# The most a disk may hold unwritten, by the kernel's own per-device limit. 0: no limit.
limit() { # MiB
  [ "$1" = 0 ] && return
  for d in $zdevs; do
    local bdi; bdi=/sys/class/bdi/$(( 0x$(stat -L -c %t "$d") )):$(( 0x$(stat -L -c %T "$d") ))
    echo 1 | sudo tee "$bdi/strict_limit" >/dev/null && echo $(( $1 * 1048576 )) | sudo tee "$bdi/max_bytes" >/dev/null || exit 1
  done
}
