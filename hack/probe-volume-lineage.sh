#!/usr/bin/env bash
# Volume lineage mechanics on a real, encrypted, file-backed ZFS pool (host side only, no guest).
# Measures what a lineage of published data volumes costs: the footprint of sparse volumes and
# clones, a rename from a machine's data dataset into a lineage, a promote, the tidy of older
# generations, space over many publishes, and many clones of one generation written at once.
# Disposable: needs root and a kernel that can load zfs. Prints a markdown report on stdout.
set -euo pipefail

POOL=lineageprobe
DIR=$(mktemp -d)
IMG="$DIR/pool.img"
KEY=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
MB=1048576
WORK_MB=${WORK_MB:-400}
CHURN_MB=${CHURN_MB:-120}
GENS=${GENS:-20}
PAR=${PAR:-16}
PAR_MB=${PAR_MB:-100}

cleanup() {
  zpool destroy -f "$POOL" 2>/dev/null || true
  rm -rf "$DIR"
}
trap cleanup EXIT INT TERM HUP

now() { date +%s%N; }
ms() { echo $((($2 - $1) / 1000000)); }
dev() { echo "/dev/zvol/$POOL/$1"; }
wait_dev() {
  local t0 t
  t0=$(now)
  for _ in $(seq 1 200); do
    if [ -e "$(dev "$1")" ]; then t=$(now); ms "$t0" "$t"; return; fi
    sleep 0.05
  done
  echo "timeout"
}
prop_mb() { echo $(($(zfs get -Hp -o value "$1" "$POOL/$2") / MB)); }
alloc_mb() { echo $(($(zpool get -Hp -o value allocated "$POOL") / MB)); }
count() { zfs list -H -t "$1" -r "$POOL/$2" 2>/dev/null | wc -l; }
churn() {
  local d=$1 off
  off=$((RANDOM % (WORK_MB - CHURN_MB)))
  head -c $((CHURN_MB * MB)) /dev/urandom > "$DIR/chunk"
  dd if="$DIR/chunk" of="$d" bs=1M seek="$off" conv=notrunc,fsync status=none
  dd if="$DIR/chunk" of="$DIR/ref" bs=1M seek="$off" conv=notrunc status=none
}
sum_dev() { head -c $((WORK_MB * MB)) "$1" | sha256sum | cut -d' ' -f1; }
mk() { zfs create -p -s -V 1G -b 16K -o compression=lz4 "$POOL/$1"; wait_dev "$1" >/dev/null; }

truncate -s 6G "$IMG"
printf '%s\n' "$KEY" | zpool create -o ashift=12 -O compression=lz4 -O atime=off \
  -O encryption=aes-256-gcm -O keyformat=hex -O keylocation=prompt "$POOL" "$IMG"
zfs create -p "$POOL/m"
zfs create -p "$POOL/v/a"
zfs create -p "$POOL/v/b"

echo "# Volume lineage probe"
echo
echo "Pool: file-backed, aes-256-gcm, lz4, ashift 12. Volumes: 1 GiB, \`create -s -V 1G -b 16K\` as the daemon makes them. Working set $WORK_MB MB of random bytes, $CHURN_MB MB rewritten per publish, $GENS publishes. Kernel $(uname -r), $(zfs version | head -1)."
echo

# --- Footprint of a sparse volume and of a clone --------------------------------------------
echo "## Footprint"
echo
mk m/r0/data
echo "- new 1 GiB volume: refreservation $(zfs get -H -o value refreservation "$POOL/m/r0/data"), used $(prop_mb used m/r0/data) MB"
head -c $((WORK_MB * MB)) /dev/urandom > "$DIR/ref"
dd if="$DIR/ref" of="$(dev m/r0/data)" bs=1M conv=fsync status=none
echo "- after $WORK_MB MB written: used $(prop_mb used m/r0/data) MB, referenced $(prop_mb referenced m/r0/data) MB"
t0=$(now); zfs rename "$POOL/m/r0/data" "$POOL/v/a/r0"; t1=$(now)
link=$(wait_dev v/a/r0)
zfs snapshot "$POOL/v/a/r0@p-r0"
zfs create -p "$POOL/m/f"
zfs clone "$POOL/v/a/r0@p-r0" "$POOL/m/f/data"; wait_dev m/f/data >/dev/null
echo "- clone of it, nothing written: used $(prop_mb used m/f/data) MB, written $(prop_mb written m/f/data) MB"
churn "$(dev m/f/data)"
head -c $((WORK_MB * MB)) "$DIR/ref" > /dev/null
echo "- clone after $CHURN_MB MB rewritten: used $(prop_mb used m/f/data) MB, written $(prop_mb written m/f/data) MB; pool $(alloc_mb) MB allocated"
zfs destroy "$POOL/m/f/data"
dd if="$(dev v/a/r0)" of="$DIR/ref" bs=1M count="$WORK_MB" status=none
echo "- first publish (rename from the machine into the lineage): $(ms "$t0" "$t1") ms, device link after $link ms"
echo

# --- Lineage A: rename, seal, promote, tidy --------------------------------------------------
echo "## Lineage with promote and tidy"
echo
echo "| gen | clone ms | link ms | rename ms | link ms | promote ms | tidy ms | datasets | snapshots | alloc MB |"
echo "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
head=r0
declare -A pr_sum
for i in $(seq 1 "$GENS"); do
  r=r$i
  zfs create -p "$POOL/m/$r"
  t0=$(now); zfs clone "$POOL/v/a/$head@p-$head" "$POOL/m/$r/data"; t1=$(now)
  cl=$(wait_dev "m/$r/data")
  # A reader (a PR run) cloned from the same generation lives two more publishes.
  zfs create -p "$POOL/m/pr$i"
  zfs clone "$POOL/v/a/$head@p-$head" "$POOL/m/pr$i/data"
  wait_dev "m/pr$i/data" >/dev/null
  pr_sum[$i]=$(sum_dev "$(dev "m/pr$i/data")")
  churn "$(dev "m/$r/data")"
  t2=$(now); zfs rename "$POOL/m/$r/data" "$POOL/v/a/$r"; t3=$(now)
  rl=$(wait_dev "v/a/$r")
  zfs snapshot "$POOL/v/a/$r@p-$r"
  t4=$(now)
  while o=$(zfs get -H -o value origin "$POOL/v/a/$r") && [[ "$o" == "$POOL/v/a/"* ]]; do
    zfs promote "$POOL/v/a/$r"
  done
  t5=$(now)
  old=$((i - 2))
  if [ "$old" -ge 1 ]; then
    [ "$(sum_dev "$(dev "m/pr$old/data")")" = "${pr_sum[$old]}" ] || { echo "reader pr$old changed under later publishes" >&2; exit 1; }
    zfs destroy "$POOL/m/pr$old/data"
  fi
  for ds in $(zfs list -H -o name -t volume -r "$POOL/v/a"); do
    [ "$ds" = "$POOL/v/a/$r" ] && continue
    if [ -z "$(zfs list -H -t snapshot -o name -r "$ds" 2>/dev/null)" ]; then zfs destroy "$ds"; fi
  done
  for s in $(zfs list -H -o name -t snapshot -r "$POOL/v/a"); do
    [ "$s" = "$POOL/v/a/$r@p-$r" ] && continue
    c=$(zfs get -H -o value clones "$s")
    if [ -z "$c" ] || [ "$c" = "-" ]; then zfs destroy "$s"; fi
  done
  t6=$(now)
  echo "| $i | $(ms "$t0" "$t1") | $cl | $(ms "$t2" "$t3") | $rl | $(ms "$t4" "$t5") | $(ms "$t5" "$t6") | $(count volume v/a) | $(count snapshot v/a) | $(alloc_mb) |"
  head=$r
done
echo
if [ "$(sum_dev "$(dev "v/a/$head")")" = "$(head -c $((WORK_MB * MB)) "$DIR/ref" | sha256sum | cut -d' ' -f1)" ]; then
  echo "Head after $GENS publishes matches the reference bytes; every reader kept its generation's bytes."
else
  echo "Head does not match the reference bytes" >&2; exit 1
fi
echo
echo "Live readers at the end: $(zfs list -H -t volume -r "$POOL/m" | wc -l); lineage used $(prop_mb used v/a) MB, pool $(alloc_mb) MB allocated."
echo

# --- Deleting a lineage while a reader lives ---------------------------------------------
echo "## Delete with a live reader"
echo
if out=$(zfs destroy -r "$POOL/v/a" 2>&1); then echo "- \`destroy -r\` of the lineage with a live reader: succeeded"; else echo "- \`destroy -r\` of the lineage with a live reader: refused (\`$(echo "$out" | head -1)\`)"; fi
for m in $(zfs list -H -o name -t volume -r "$POOL/m"); do zfs destroy "$m"; done
t0=$(now); zfs destroy -r "$POOL/v/a"; t1=$(now)
echo "- after its readers are destroyed: \`destroy -r\` in $(ms "$t0" "$t1") ms; pool $(alloc_mb) MB allocated"
echo

# --- Control: the same publishes without promote or tidy ------------------------------------
mk m/c0/data
head -c $((WORK_MB * MB)) /dev/urandom > "$DIR/ref"
dd if="$DIR/ref" of="$(dev m/c0/data)" bs=1M conv=fsync status=none
zfs rename "$POOL/m/c0/data" "$POOL/v/b/c0"; zfs snapshot "$POOL/v/b/c0@p-c0"; head=c0
for i in $(seq 1 "$GENS"); do
  zfs create -p "$POOL/m/c$i"
  zfs clone "$POOL/v/b/$head@p-$head" "$POOL/m/c$i/data"; wait_dev "m/c$i/data" >/dev/null
  churn "$(dev "m/c$i/data")"
  zfs rename "$POOL/m/c$i/data" "$POOL/v/b/c$i"; zfs snapshot "$POOL/v/b/c$i@p-c$i"; head=c$i
done
echo "## Control without promote or tidy"
echo
echo "After $GENS publishes: $(count volume v/b) datasets, $(count snapshot v/b) snapshots, pool $(alloc_mb) MB allocated."
if out=$(zfs destroy "$POOL/v/b/c0" 2>&1); then echo "- destroy of the first generation: succeeded"; else echo "- destroy of the first generation: refused (\`$(echo "$out" | head -1)\`)"; fi
echo

# --- Promote with a snapshot name collision --------------------------------------------------
zfs snapshot "$POOL/v/b/$head@same"
zfs clone "$POOL/v/b/$head@same" "$POOL/v/b/x"; wait_dev v/b/x >/dev/null
zfs snapshot "$POOL/v/b/x@same"
echo "## Promote over an equal snapshot name"
echo
if out=$(zfs promote "$POOL/v/b/x" 2>&1); then echo "- promote: succeeded"; else echo "- promote: refused (\`$(echo "$out" | head -1)\`)"; fi
zfs destroy -r "$POOL/v/b/x"
echo

# --- Many clones of one generation written at once ---------------------------------------------
echo "## $PAR clones of one generation"
echo
for i in $(seq 1 "$PAR"); do zfs create -p "$POOL/m/p$i"; done
t0=$(now)
for i in $(seq 1 "$PAR"); do zfs clone "$POOL/v/b/$head@p-$head" "$POOL/m/p$i/data" & done
wait
t1=$(now)
for i in $(seq 1 "$PAR"); do wait_dev "m/p$i/data" >/dev/null; done
t2=$(now)
head -c $((PAR_MB * MB)) /dev/urandom > "$DIR/chunk"
t3=$(now)
for i in $(seq 1 "$PAR"); do dd if="$DIR/chunk" of="$(dev "m/p$i/data")" bs=1M oflag=direct conv=fsync status=none & done
wait
t4=$(now)
total=$((PAR * PAR_MB))
echo "- $PAR clones made at once: $(ms "$t0" "$t1") ms, every device link present after $(ms "$t0" "$t2") ms"
echo "- $PAR writers of $PAR_MB MB each, direct and synced, at once: $(ms "$t3" "$t4") ms, $((total * 1000 / ($(ms "$t3" "$t4") + 1))) MB/s in total"
echo "- each clone after its write: used $(prop_mb used m/p1/data) MB; pool $(alloc_mb) MB allocated"
