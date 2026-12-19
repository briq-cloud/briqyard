#!/bin/bash
# briqyard#350 rehearsal: kill a buffered writer on a zvol, destroy the zvol, many times in parallel.
# Runs inside a disposable Ubuntu 26.04 VM as root (vdb and vdc are the pool's two disks).
set -u
exec >/dev/ttyS0 2>&1
journalctl -f -n0 -o short-monotonic -u systemd-logind -u systemd-shutdown -p info > /dev/ttyS0 2>&1 &
set -x
DURATION=${DURATION:-1200}
WORKERS=${WORKERS:-8}
echo "REPRO-START kernel=$(uname -r) zfs_module=$(cat /sys/module/zfs/version 2>/dev/null) zfsutils=$(dpkg-query -W -f='${Version}' zfsutils-linux)"
modprobe zfs
echo "$(cat /etc/repro-blkmq 2>/dev/null || echo 0)" > /sys/module/zfs/parameters/zvol_use_blk_mq
echo "zvol_use_blk_mq=$(cat /sys/module/zfs/parameters/zvol_use_blk_mq)"
lsblk -o NAME,SIZE,SERIAL,TYPE; ls -l /dev/disk/by-id | grep -a virtio
if ! timeout 120 zpool create -f -o ashift=12 -o autotrim=on -O compression=lz4 -O mountpoint=none byard mirror /dev/disk/by-id/virtio-zd1 /dev/disk/by-id/virtio-zd2; then
  echo "BLOCK-DISK POOL FAILED rc=$?"; ps -eo pid,stat,wchan:30,comm | grep -a -E "zpool|udev" ; dmesg | tail -30
  pkill -9 zpool; sleep 2
  zpool destroy -f byard 2>/dev/null
  truncate -s 12G /var/lib/pool1.img /var/lib/pool2.img
  zpool create -f -o ashift=12 -O compression=lz4 -O mountpoint=none byard mirror /var/lib/pool1.img /var/lib/pool2.img
fi
zpool status byard
zfs create byard/m
zfs create -V 2G -b 16K -o compression=lz4 byard/base
udevadm settle
dd if=/dev/urandom of=/dev/zvol/byard/base bs=1M count=512 oflag=direct status=none
zfs snapshot byard/base@base
dmesg -w > /var/log/dmesg-follow.log 2>&1 &
set +x
START=$(date +%s)
END=$((START+DURATION))

waitdev() {
  local n=$1 i d
  for i in $(seq 1 200); do
    d=$(readlink -f "/dev/zvol/$n" 2>/dev/null)
    if [ -b "$d" ] && [ "$(/usr/lib/udev/zvol_id "$d" 2>/dev/null)" = "$n" ]; then echo "$d"; return 0; fi
    sleep 0.05
  done
  return 1
}

worker() {
  local w=$1 c=0 id dd rd p1 p2 p3 mode t
  while [ "$(date +%s)" -lt "$END" ] && [ ! -e /tmp/stop ]; do
    c=$((c+1))
    id=w${w}c${c}r$RANDOM
    zfs create -p -s -V 50G -b 16K -o compression=lz4 "byard/m/$id/data" || { echo "create failed $id"; continue; }
    zfs clone byard/base@base "byard/m/$id/root" || { echo "clone failed $id"; }
    dd=$(waitdev "byard/m/$id/data") || { echo "no data dev $id"; continue; }
    rd=$(waitdev "byard/m/$id/root") || rd=
    fio --name=data --filename="$dd" --rw=randwrite --bs=16k --ioengine=psync --direct=0 --fsync=64 --size=8g --time_based --runtime=30 --numjobs=2 --group_reporting >/dev/null 2>&1 &
    p1=$!
    p2=
    if [ -n "$rd" ]; then
      fio --name=root --filename="$rd" --rw=randwrite --bs=4k --ioengine=psync --direct=0 --fsync=16 --size=1g --time_based --runtime=30 --group_reporting >/dev/null 2>&1 &
      p2=$!
    fi
    ( while :; do blkdiscard -o $(( (RANDOM % 1000) * 4194304 )) -l 33554432 "$dd" 2>/dev/null; sleep 0.2; done ) &
    p3=$!
    sleep "0.$((RANDOM % 9))$((RANDOM % 9))"; sleep $((RANDOM % 4))
    pkill -9 -P "$p1" 2>/dev/null; kill -9 "$p1" 2>/dev/null
    if [ -n "$p2" ]; then pkill -9 -P "$p2" 2>/dev/null; kill -9 "$p2" 2>/dev/null; fi
    pkill -9 -P "$p3" 2>/dev/null; kill -9 "$p3" 2>/dev/null
    wait "$p1" $p2 "$p3" 2>/dev/null
    mode=$((c % 3))
    if [ "$mode" -ne 2 ]; then
      for t in $(seq 1 600); do zfs destroy -r "byard/m/$id" 2>/dev/null && break; sleep 0.1; done
    else
      sleep 2
      zfs destroy -r "byard/m/$id" 2>/dev/null || { sleep 3; zfs destroy -r "byard/m/$id" 2>/dev/null || echo "destroy deferred $id"; }
    fi
    echo "$(date +%s) w$w cycle $c done" | tee -a /var/log/repro.log
    if [ "$(cat /proc/sys/kernel/tainted)" != 0 ]; then echo "TAINTED $(cat /proc/sys/kernel/tainted) after $id"; touch /tmp/stop; fi
  done
}

pids=
for w in $(seq 1 "$WORKERS"); do worker "$w" & pids="$pids $!"; done
wait $pids
echo "REPRO-RESULT tainted=$(cat /proc/sys/kernel/tainted) elapsed_s=$(( $(date +%s) - START )) cycles=$(grep -c 'cycle .* done' /var/log/repro.log 2>/dev/null)"
echo "--- D-state:"; ps -eo pid,stat,wchan:30,comm | awk '$2 ~ /^D/' | head -20
echo "--- dmesg:"; dmesg | grep -n -i -E "oops|BUG:|general protection|hung task|blocked for more|Call Trace|zvol|zio_" | head -60
echo "REPRO-DONE"
sync
sleep 600
