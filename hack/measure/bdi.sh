#!/usr/bin/env bash
# The kernel alone, no VM: a cgroup that writes a zvol and then needs its memory, under each
# way of bounding what is unwritten. Disposable host only.
#   bdi.sh OUT
set -uo pipefail
OUT=$1
D=$(dirname "$0")
gcc -O2 -static -pthread -o /tmp/fill "$D/fill.c" || exit 1
sudo apt-get install -y -qq zfsutils-linux >/dev/null
sudo modprobe zfs
truncate -s 60G /tmp/pool.img && sudo zpool create -O compression=lz4 p /tmp/pool.img && sudo zfs create -s -V 40G p/v
sudo udevadm settle; dev=/dev/zvol/p/v
bdi=/sys/class/bdi/$(( 0x$(stat -L -c %t $dev) )):$(( 0x$(stat -L -c %T $dev) ))
G=/sys/fs/cgroup/t
echo '+memory' | sudo tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null
echo "kernel $(uname -r); $(cat $bdi/strict_limit) $(cat $bdi/max_ratio); dirty_ratio $(cat /proc/sys/vm/dirty_ratio)"

config() { # name
  echo 0 | sudo tee $bdi/strict_limit >/dev/null; echo 100 | sudo tee $bdi/max_ratio >/dev/null
  sudo sysctl -q vm.dirty_ratio=20 vm.dirty_background_ratio=10
  high=max rate=256 extra=0
  case $1 in *fast) rate=1024 ;; esac
  case ${1%fast} in
  # The ceiling N MiB higher, memory.high where production has it.
  plus*) extra=${1%fast}; extra=${extra#plus}; high=$(( (MAX - 64) << 20 )) ;;
  none) ;;
  strict64) echo 1 | sudo tee $bdi/strict_limit >/dev/null; echo $(( 64 << 20 )) | sudo tee $bdi/max_bytes >/dev/null ;;
  strict1024) echo 1 | sudo tee $bdi/strict_limit >/dev/null; echo $(( 1024 << 20 )) | sudo tee $bdi/max_bytes >/dev/null ;;
  strict256) echo 1 | sudo tee $bdi/strict_limit >/dev/null; echo $(( 256 << 20 )) | sudo tee $bdi/max_bytes >/dev/null ;;
  max64) echo $(( 64 << 20 )) | sudo tee $bdi/max_bytes >/dev/null ;;
  global64) sudo sysctl -q vm.dirty_bytes=$(( 64 << 20 )) vm.dirty_background_bytes=$(( 32 << 20 )) ;;
  global256) sudo sysctl -q vm.dirty_bytes=$(( 256 << 20 )) vm.dirty_background_bytes=$(( 128 << 20 )) ;;
  high64) high=$(( (MAX - 64) << 20 )) ;;
  high128) high=$(( (MAX - 128) << 20 )) ;;
  high256) high=$(( (MAX - 256) << 20 )) ;;
  high) high=$(( (MAX - 512) << 20 )) ;;
  esac
}
in_group() { sudo sh -c "echo \$\$ > $G/cgroup.procs && exec $*"; }
field() { sudo awk -v k="$1" '$1==k{print int($2/1048576)}' $G/memory.stat; }
MAX=${MAX:-4352}   # the ceiling: 4352 is a 4 GiB guest's
[ -n "${ARC:-}" ] && echo $(( ARC << 20 )) | sudo tee /sys/module/zfs/parameters/zfs_arc_max >/dev/null
echo -e "config\tcase\trep\tkilled\tseconds\tMBps_alone\tunwritten_before\tunwritten_peak\twriter_s" > "$OUT/bdi.tsv"
for c in ${CONFIGS:-none strict64 strict256 max64 global64 high}; do
  config $c
  # What the limit costs a writer that has memory to spare.
  sudo mkdir -p $G; echo $(( (MAX + extra) << 20 )) | sudo tee $G/memory.max >/dev/null; [ $high = max ] || echo $high | sudo tee $G/memory.high >/dev/null
  # What the kernel applies, and what its throttle sees while one writer has memory to spare.
  echo "$c: strict_limit $(cat $bdi/strict_limit) max_bytes $(cat $bdi/max_bytes) max_ratio $(cat $bdi/max_ratio)"
  T=/sys/kernel/tracing
  sudo sh -c "echo > $T/trace"; sudo sh -c "echo 1 > $T/events/writeback/balance_dirty_pages/enable"
  echo 0 > /tmp/peak
  ( peak=0; while [ -d $G ]; do u=$(( $(field file_dirty 2>/dev/null) + $(field file_writeback 2>/dev/null) )); [ $u -gt $peak ] && peak=$u && echo $peak > /tmp/peak; sleep 0.05; done ) 2>/dev/null & w=$!
  sync; alone=$(in_group /tmp/fill stream $dev 8192 | awk '{print int(8192*1.048576/$(NF-1))}')
  sudo sh -c "echo 0 > $T/events/writeback/balance_dirty_pages/enable"
  kill $w 2>/dev/null; wait $w 2>/dev/null
  echo "$c: alone $alone MB/s, unwritten peak $(cat /tmp/peak) MiB, throttle events $(sudo grep -c balance_dirty_pages $T/trace)"
  sudo grep balance_dirty_pages $T/trace | awk 'NR%500==1' | head -n 12 || true
  sudo rmdir $G
  for case in ${CASES:-stream}; do
    for rep in $(seq "${REPS:-10}"); do
      sudo mkdir -p $G; echo $(( (MAX + extra) << 20 )) | sudo tee $G/memory.max >/dev/null; [ $high = max ] || echo $high | sudo tee $G/memory.high >/dev/null
      echo 1 | sudo tee $G/memory.oom.group >/dev/null; echo 0 | sudo tee $G/memory.swap.max >/dev/null
      sync
      ( peak=0; while [ -d $G ]; do u=$(( $(field file_dirty 2>/dev/null) + $(field file_writeback 2>/dev/null) )); [ $u -gt $peak ] && peak=$u && echo $peak > /tmp/peak; sleep 0.05; done ) 2>/dev/null & w=$!
      echo 0 > /tmp/peak; began=$(date +%s.%N)
      if [ $case = fill ]; then
        # Written with memory free, then the memory is taken at once: all but 96 MiB.
        in_group /tmp/fill stream $dev 1024 >/dev/null
        before=$(( $(field file_dirty) + $(field file_writeback) ))
        in_group env KEEP=1 /tmp/fill go $(( MAX - 96 )) 4 >/dev/null 2>&1
      else
        # Written while the memory fills, as a guest's page cache does under a large copy.
        before=-
        in_group timeout 900 /tmp/fill stream $dev ${WRITE:-8192} >/tmp/writer.log 2>&1 & wr=$!
        sleep 1
        in_group env KEEP=25 /tmp/fill grow $(( MAX - 96 )) $rate >/dev/null 2>&1
        wait $wr
      fi
      secs=$(echo "$(date +%s.%N) - $began" | bc)
      killed=$(sudo awk '$1=="oom_kill"{print ($2>0)}' $G/memory.events)
      sudo sh -c "cat $G/cgroup.procs | xargs -r kill -9" 2>/dev/null; sleep 1
      sudo rmdir $G; wait $w 2>/dev/null
      echo -e "$c\t$case\t$rep\t$killed\t$secs\t$alone\t$before\t$(cat /tmp/peak)\t$(awk '/ in /{print $(NF-1)}' /tmp/writer.log 2>/dev/null)" | tee -a "$OUT/bdi.tsv"
    done
  done
done
