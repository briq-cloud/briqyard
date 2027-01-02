#!/usr/bin/env bash
# SYL-901: unwritten data under a machine that then takes its memory.
#   writeback.sh kill native|guest OUT      writeback.sh speed OUT
. "$(dirname "$0")/lib.sh"
PART=$1
if [ "$PART" = kill ]; then
  FILL=$2 OUT=$3
  echo -e "fill\tlimit_MiB\twrite_MiB\trep\tkilled\twrite\tfill_result\tunwritten0\tfile0\tunwritten_max\twriteback_last\tfile_last" > "$OUT/kill-$FILL.tsv"
  for rep in $(seq "${REPS:-10}"); do
    for lim in ${LIMITS:-0 32 64 128}; do
      for w in ${WRITES:-1024 2048}; do
        phase "$FILL limit=$lim write=$w rep=$rep"
        new; ceiling $(( SIZE + 240 )); [ "$FILL" = stream ] || hold 3072; limit "$lim"
        k0=$(kills)
        sudo python3 -I "$D/sample.py" "$CG" /tmp/samples & sampler=$!
        if [ "$FILL" = stream ]; then wrote=-; else wrote=$(x "fill write /data/w $w" 2>&1 | tail -n 1); fi
        u0=$(( ($(stat_of file_dirty) + $(stat_of file_writeback)) >> 20 )); f0=$(( $(stat_of file) >> 20 ))
        if [ "$FILL" = native ]; then
          # All but 160 MiB of what is not page cache: what a full 16 GiB guest leaves.
          left=$(( $(stat_of anon) + $(stat_of kernel) - $(stat_of slab_reclaimable) ))
          mb=$(( SIZE + 240 - (left >> 20) - 160 ))
          out=$(sudo sh -c "echo \$\$ > $CG/cgroup.procs && HUGE=1 KEEP=2 exec /tmp/fill go $mb 4" 2>&1 | tail -n 1)
        elif [ "$FILL" = stream ]; then
          out=$(x "fill stream /data/w $w" 2>&1 | tail -n 1)
        else
          out=$(x "MARGIN=64 fill go 0 8" 2>&1 | tail -n 1)
        fi
        sleep 3
        sudo pkill -f "sample.py $CG" 2>/dev/null; wait $sampler 2>/dev/null
        killed=$(( $(kills) - k0 ))
        tail=$(python3 -I - /tmp/samples <<'PY'
import sys
rows = [l.split() for l in open(sys.argv[1]) if len(l.split()) == 8]
full = [r for r in rows if int(r[1]) > 0]
peak = max(int(r[1]) for r in full)
atmax = [r for r in full if int(r[1]) > peak - (32 << 20)]
last = atmax[-1]
print(max(int(r[6]) + int(r[7]) for r in rows) >> 20, int(last[7]) >> 20, int(last[3]) >> 20, sep="\t")
PY
)
        echo -e "$FILL\t$lim\t$w\t$rep\t$killed\t$wrote\t$out\t$u0\t$f0\t$tail" | tee -a "$OUT/kill-$FILL.tsv"
        [ $killed -gt 0 ] && [ ! -f "$OUT/samples-$FILL-$lim.txt" ] && cp /tmp/samples "$OUT/samples-$FILL-$lim.txt"
        gone
      done
    done
  done
else
  OUT=$2
  echo -e "round\tlimit_MiB\tworkload\tMBps\tIOPS\tp99_ms" > "$OUT/speed.tsv"
  new
  x 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fio >/dev/null && echo installed'
  x 'fio --name=p --filename=/data/f --rw=write --bs=1M --size=8G --end_fsync=1 >/dev/null && echo prepared'
  base='--filename=/data/f --size=8G --ioengine=libaio --direct=1 --group_reporting --output-format=json'
  for round in 1 2 3; do
    for lim in 0 32 64 128; do
      # A new machine has new zvols only: on the same one, the limit is set back by hand.
      if [ "$lim" = 0 ]; then
        for d in $zdevs; do
          bdi=/sys/class/bdi/$(( 0x$(stat -L -c %t "$d") )):$(( 0x$(stat -L -c %T "$d") ))
          echo 0 | sudo tee "$bdi/strict_limit" >/dev/null; echo 100 | sudo tee "$bdi/max_ratio" >/dev/null
        done
      else limit "$lim"; fi
      for w in "seqwrite --rw=write --bs=1M --iodepth=16 --runtime=45 --time_based --end_fsync=1" \
               "randwrite --rw=randwrite --bs=16k --iodepth=32 --numjobs=4 --runtime=45 --time_based --end_fsync=1" \
               "fsync --rw=randwrite --bs=4k --iodepth=16 --numjobs=4 --fsync=64 --runtime=45 --time_based" \
               "burst --rw=write --bs=1M --iodepth=16 --io_size=1G"; do
        name=${w%% *}
        sync; x sync
        x "fio --name=$name $base ${w#* }" > /tmp/fio.json
        jq -r --arg r "$round" --arg l "$lim" --arg n "$name" '.jobs[0].write | [$r, $l, $n, (.bw_bytes/1e6|floor), (.iops|floor), ((.clat_ns.percentile["99.000000"] // 0)/1e6*10|floor/10)] | @tsv' /tmp/fio.json | tee -a "$OUT/speed.tsv"
      done
    done
  done
  gone
fi
phase done
