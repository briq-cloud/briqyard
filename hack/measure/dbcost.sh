#!/usr/bin/env bash
# What the cap of briqyard#425 costs a database larger than its memory, on a guest with free
# memory that reads it directly: random 8 KiB reads, released daemon against fixed.
#   dbcost.sh OUT
. "$(dirname "$0")/lib.sh"
OUT=$1 DATA=${DATA:-56}
echo -e "round\tdaemon\tdistribution\tIOPS\tmean_ms\tp50_ms\tp99_ms\tdisk_read_IOPS\tdrops\tfile_MiB\tslab_MiB" > "$OUT/dbcost.tsv"
new
x 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio >/dev/null && echo installed'
phase prepare
x "fio --name=p --filename=/data/db --rw=write --bs=1M --size=${DATA}G --refill_buffers --direct=1 --iodepth=16 --ioengine=libaio --end_fsync=1 >/dev/null && echo prepared"
sudo zpool list -v; df -h /
pool=$(sudo zpool status -P | awk '$1 ~ /^\// {print $1; exit}')
disk=$(lsblk -no PKNAME "$(findmnt -n -o SOURCE /)" | head -n 1)
sudo test -f "$pool" && [ -n "$disk" ] || { echo "no pool file or disk: $pool $disk" >&2; exit 1; }
# The pool is a file on this runner: without this the runner's own page cache answers for the
# disk. The machine's cache of its zvols is another mapping and is not touched.
sudo python3 -I -c '
import os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
while True:
    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    time.sleep(0.5)
' "$pool" & evict=$!
reads() { awk -v d="$disk" '$3==d{print $4}' /proc/diskstats; }
for round in 1 2 3; do
  for daemon in released fixed; do
    swap $daemon
    for dist in random zipf:1.1; do
      phase "$round $daemon $dist"
      sudo sh -c "echo 64G > $CG/memory.reclaim" 2>/dev/null
      job="--name=q --filename=/data/db --size=${DATA}G --rw=randread --bs=8k --ioengine=libaio --direct=1 --iodepth=8 --numjobs=4 --group_reporting --norandommap --random_distribution=$dist"
      # Warmed first, then measured: the cache and its index reach their steady state.
      x "fio $job --runtime=150 --time_based >/dev/null"
      read -r d0 <<<"$(metric drops)"; r0=$(reads)
      x "fio $job --runtime=90 --time_based --output-format=json" > /tmp/fio.json
      r1=$(reads); d1=$(metric drops)
      jq -r --arg r "$round" --arg d "$daemon" --arg n "$dist" --arg disk "$(( (r1 - r0) / 90 ))" --arg drops "$(( d1 - d0 ))" \
        --arg f "$(( $(stat_of file) >> 20 ))" --arg s "$(( $(stat_of slab_reclaimable) >> 20 ))" \
        '.jobs[0].read | [$r, $d, $n, (.iops|floor), (.clat_ns.mean/1e4|floor/100), (.clat_ns.percentile["50.000000"]/1e4|floor/100), (.clat_ns.percentile["99.000000"]/1e4|floor/100), $disk, $drops, $f, $s] | @tsv' /tmp/fio.json | tee -a "$OUT/dbcost.tsv"
    done
  done
done
sudo kill $evict 2>/dev/null
gone
phase done
