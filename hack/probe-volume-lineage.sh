#!/usr/bin/env bash
# Volume lineage mechanics on a real, encrypted, file-backed ZFS pool (host side only, no guest).
# Measures what a lineage of published data volumes costs: the footprint of sparse volumes and
# clones, a rename from a machine's data dataset into a lineage, a promote, the tidy of older
# generations, space over many publishes, and many clones of one generation written at once.
# Disposable: needs root and a kernel that can load zfs. Prints a markdown report on stdout.
set -euo pipefail

POOL=lineageprobe$$
MADE=0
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
  local p
  for p in $(jobs -p); do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$MADE" = 1 ]; then zpool destroy -f "$POOL" 2>/dev/null || true; fi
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
  echo "no device link for $1 after 10 s" >&2
  exit 1
}
fail() { echo "FAILED: $*" >&2; exit 1; }
check() { local what=$1; shift; "$@" || fail "$what"; }
has_seal() { zfs list -H -t snapshot -o name -r "$POOL/v/$1" | grep -q "@p-$2$"; }
prop_mb() { echo $(($(zfs get -Hp -o value "$1" "$POOL/$2") / MB)); }
alloc_mb() { echo $(($(zpool get -Hp -o value allocated "$POOL") / MB)); }
count() { zfs list -H -t "$1" -r "$POOL/$2" | wc -l; }
churn() {
  local d=$1 ref=${2:-$DIR/ref} off
  off=$((RANDOM % (WORK_MB - CHURN_MB)))
  head -c $((CHURN_MB * MB)) /dev/urandom > "$DIR/chunk"
  dd if="$DIR/chunk" of="$d" bs=1M seek="$off" conv=notrunc,fsync status=none
  dd if="$DIR/chunk" of="$ref" bs=1M seek="$off" conv=notrunc status=none
}
sum_dev() { head -c $((WORK_MB * MB)) "$1" | sha256sum | cut -d' ' -f1; }
sum_ref() { head -c $((WORK_MB * MB)) "$1" | sha256sum | cut -d' ' -f1; }
mk() { zfs create -p -s -V 1G -b 16K -o compression=lz4 "$POOL/$1"; wait_dev "$1" >/dev/null; }
# A publish: the machine's data disk becomes the lineage's generation named after it, sealed,
# then promoted until its origin is outside the lineage.
publish() {
  local l=$1 m=$2 o
  zfs rename "$POOL/m/$m/data" "$POOL/v/$l/$m"
  zfs snapshot "$POOL/v/$l/$m@p-$m"
  while o=$(zfs get -H -o value origin "$POOL/v/$l/$m") && [[ "$o" == "$POOL/v/$l/"* ]]; do
    zfs promote "$POOL/v/$l/$m"
  done
}
# The lineage's tidy, repeated until nothing goes: a non-head dataset without snapshots, then a
# snapshot other than the head's seal and the generations readers named that nothing clones.
# An empty head deletes everything.
tidy() {
  local l=$1 head=$2 keep=${3:-} changed=1 ds s c
  while [ "$changed" = 1 ]; do
    changed=0
    for ds in $(zfs list -H -o name -t volume -r "$POOL/v/$l"); do
      [ "$ds" = "$POOL/v/$l/$head" ] && continue
      if [ -z "$(zfs list -H -t snapshot -o name -r "$ds" 2>/dev/null)" ]; then zfs destroy "$ds"; changed=1; fi
    done
    for s in $(zfs list -H -o name -t snapshot -r "$POOL/v/$l"); do
      [ "$s" = "$POOL/v/$l/$head@p-$head" ] && continue
      [ -n "$keep" ] && [[ "$s" == *"@p-$keep" ]] && continue
      c=$(zfs get -H -o value clones "$s")
      if [ -z "$c" ] || [ "$c" = "-" ]; then zfs destroy "$s"; changed=1; fi
    done
  done
}
# A clone of a generation, found by its seal's name wherever promotes moved the seal.
attach() {
  local l=$1 gen=$2 m=$3 seal
  seal=$(zfs list -H -o name -t snapshot -r "$POOL/v/$l" | grep "@p-$gen$") || fail "no seal of $gen in lineage $l"
  zfs create -p "$POOL/m/$m"
  zfs clone "$seal" "$POOL/m/$m/data"
  wait_dev "m/$m/data" >/dev/null
  head -c $((WORK_MB * MB)) "$(dev "m/$m/data")" > "$DIR/ref-$m"
}

truncate -s 6G "$IMG"
printf '%s\n' "$KEY" | zpool create -o ashift=12 -O compression=lz4 -O atime=off \
  -O encryption=aes-256-gcm -O keyformat=hex -O keylocation=prompt "$POOL" "$IMG"
MADE=1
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
rr=$(zfs get -H -o value refreservation "$POOL/m/r0/data"); u0=$(prop_mb used m/r0/data)
echo "- new 1 GiB volume: refreservation $rr, used $u0 MB"
check "a new volume is sparse" [ "$rr" = none ] && check "a new volume uses nothing" [ "$u0" -le 1 ]
head -c $((WORK_MB * MB)) /dev/urandom > "$DIR/ref"
dd if="$DIR/ref" of="$(dev m/r0/data)" bs=1M conv=fsync status=none
u1=$(prop_mb used m/r0/data)
echo "- after $WORK_MB MB written: used $u1 MB, referenced $(prop_mb referenced m/r0/data) MB"
check "a volume uses what was written" [ "$u1" -ge "$WORK_MB" ] && check "and not more" [ "$u1" -le $((WORK_MB + 16)) ]
t0=$(now); zfs rename "$POOL/m/r0/data" "$POOL/v/a/r0"; t1=$(now)
link=$(wait_dev v/a/r0)
zfs snapshot "$POOL/v/a/r0@p-r0"
zfs create -p "$POOL/m/f"
zfs clone "$POOL/v/a/r0@p-r0" "$POOL/m/f/data"; wait_dev m/f/data >/dev/null
u2=$(prop_mb used m/f/data)
echo "- clone of it, nothing written: used $u2 MB, written $(prop_mb written m/f/data) MB"
check "a fresh clone uses nothing" [ "$u2" -le 1 ]
cp "$DIR/ref" "$DIR/ref-f"
churn "$(dev m/f/data)" "$DIR/ref-f"
u3=$(prop_mb used m/f/data)
echo "- clone after $CHURN_MB MB rewritten: used $u3 MB, written $(prop_mb written m/f/data) MB; pool $(alloc_mb) MB allocated"
check "a clone uses only what it rewrote" [ "$u3" -ge "$CHURN_MB" ] && check "and not more" [ "$u3" -le $((CHURN_MB + 16)) ]
zfs destroy "$POOL/m/f/data"
echo "- first publish (rename from the machine into the lineage): $(ms "$t0" "$t1") ms, device link after $link ms"
echo

# --- Lineage A: rename, seal, promote, tidy --------------------------------------------------
echo "## Lineage with promote and tidy"
echo
echo "Tidy ms is the tidy alone (the reader's checksum and destroy are outside it)."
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
  tp=$(now)
  old=$((i - 2))
  if [ "$old" -ge 1 ]; then
    [ "$(sum_dev "$(dev "m/pr$old/data")")" = "${pr_sum[$old]}" ] || { echo "reader pr$old changed under later publishes" >&2; exit 1; }
    zfs destroy "$POOL/m/pr$old/data"
  fi
  t5=$(now)
  tidy a "$r"
  t6=$(now)
  echo "| $i | $(ms "$t0" "$t1") | $cl | $(ms "$t2" "$t3") | $rl | $(ms "$t4" "$tp") | $(ms "$t5" "$t6") | $(count volume v/a) | $(count snapshot v/a) | $(alloc_mb) |"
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
if out=$(zfs destroy -r "$POOL/v/a" 2>&1); then fail "destroy -r of a lineage with a live reader succeeded"; else echo "- \`destroy -r\` of the lineage with a live reader: refused (\`$(echo "$out" | head -1)\`)"; fi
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
if out=$(zfs destroy "$POOL/v/b/c0" 2>&1); then fail "the first generation of an untidied chain was destroyed"; else echo "- destroy of the first generation: refused (\`$(echo "$out" | head -1)\`)"; fi
echo

# --- Promote with a snapshot name collision --------------------------------------------------
zfs snapshot "$POOL/v/b/$head@same"
zfs clone "$POOL/v/b/$head@same" "$POOL/v/b/x"; wait_dev v/b/x >/dev/null
zfs snapshot "$POOL/v/b/x@same"
echo "## Promote over an equal snapshot name"
echo
if out=$(zfs promote "$POOL/v/b/x" 2>&1); then fail "a promote over an equal snapshot name succeeded"; else echo "- promote: refused (\`$(echo "$out" | head -1)\`)"; fi
zfs destroy -r "$POOL/v/b/x"
echo

# --- Publishers of one generation, and a publisher behind with a pinned middle ----------------
expect() { # lineage head datasets snapshots
  local got_ds got_s
  got_ds=$(count volume "v/$1"); got_s=$(count snapshot "v/$1")
  [ "$(sum_dev "$(dev "v/$1/$2")")" = "$(sum_ref "$DIR/ref-$2")" ] || { echo "lineage $1: head $2 bytes differ" >&2; exit 1; }
  echo "$got_ds datasets, $got_s snapshots, head bytes exact"
  [ "$got_ds" = "$3" ] && [ "$got_s" = "$4" ] || { echo "lineage $1: expected $3 datasets and $4 snapshots" >&2; exit 1; }
}
echo "## Several publishers"
echo
zfs create -p "$POOL/v/c"
mk m/c0/data
head -c $((WORK_MB * MB)) /dev/urandom > "$DIR/ref-c0"
dd if="$DIR/ref-c0" of="$(dev m/c0/data)" bs=1M conv=fsync status=none
publish c c0
for n in 2 3; do
  base=$(zfs list -H -o name -t volume -r "$POOL/v/c" | head -1); base=${base##*/}
  for k in $(seq 1 "$n"); do attach c "$base" "x$n$k"; churn "$(dev "m/x$n$k/data")" "$DIR/ref-x$n$k"; done
  for k in $(seq 1 "$n"); do publish c "x$n$k"; tidy c "x$n$k"; done
  res=$(expect c "x$n$n" 1 1)
  echo "- $n publishers of one generation, published in turn, tidied after each: $res"
done
# A publisher two generations behind, with a reader pinning the middle generation.
attach c x33 behind; churn "$(dev m/behind/data)" "$DIR/ref-behind"
attach c x33 g1; churn "$(dev m/g1/data)" "$DIR/ref-g1"; publish c g1; tidy c g1
attach c g1 g2; churn "$(dev m/g2/data)" "$DIR/ref-g2"; publish c g2
# A reader admitted on g1 before g2's publish, not yet cloned: the tidy keeps its generation.
tidy c g2 g1
check "the tidy keeps a named reader's generation" has_seal c g1
# Its clone then finds g1's seal where g2's promote moved it.
attach c g1 reader; rsum=$(sum_ref "$DIR/ref-reader")
check "a clone from a moved seal has g1's bytes" [ "$rsum" = "$(sum_ref "$DIR/ref-g1")" ]
tidy c g2
t0=$(now); publish c behind; t1=$(now); tidy c behind; t2=$(now)
[ "$(sum_dev "$(dev m/reader/data)")" = "$rsum" ] || { echo "the reader of the middle generation changed" >&2; exit 1; }
mid_ds=$(count volume v/c); mid_s=$(count snapshot v/c)
echo "- a publisher two generations behind (publish $(ms "$t0" "$t1") ms, tidy $(ms "$t1" "$t2") ms), a reader of the middle one still exact: $mid_ds datasets, $mid_s snapshots"
check "the pinned middle keeps 2 datasets and 3 snapshots" [ "$mid_ds" = 2 ] && check "(snapshots)" [ "$mid_s" = 3 ]
check "the behind publisher is the head" [ "$(sum_dev "$(dev v/c/behind)")" = "$(sum_ref "$DIR/ref-behind")" ]
zfs destroy "$POOL/m/reader/data"; tidy c behind
res=$(expect c behind 1 1)
echo "- after the reader goes: $res"
t0=$(now); tidy c none; t1=$(now)
echo "- delete with no reader (the tidy with no head): $(count volume v/c) datasets, $(count snapshot v/c) snapshots left, $(ms "$t0" "$t1") ms"
[ "$(count volume v/c)" = 0 ] && [ "$(count snapshot v/c)" = 0 ] || { echo "lineage c not empty after delete" >&2; exit 1; }
echo

# --- volmode=none on the lineages: no device nodes for disks no guest uses -----------------------
echo "## volmode=none under v/"
echo
zfs create -p -o volmode=none "$POOL/v/d"
mk m/d0/data
t0=$(now); zfs rename "$POOL/m/d0/data" "$POOL/v/d/d0"; t1=$(now)
udevadm settle || true
echo "- rename into a volmode=none parent: $(ms "$t0" "$t1") ms; device node after settle: $([ -e "$(dev v/d/d0)" ] && echo present || echo absent); volmode $(zfs get -H -o value,source volmode "$POOL/v/d/d0" | tr '\t' ' ')"
zfs set volmode=none "$POOL/v/d/d0"; udevadm settle || true
echo "- volmode=none set on the renamed volume itself: device node after settle: $([ -e "$(dev v/d/d0)" ] && echo present || echo absent)"
check "volmode=none set on a volume removes its node" [ ! -e "$(dev v/d/d0)" ]
zfs snapshot "$POOL/v/d/d0@p-d0"
zfs create -p "$POOL/m/d1"
t0=$(now); zfs clone "$POOL/v/d/d0@p-d0" "$POOL/m/d1/data"; t1=$(now)
link=$(wait_dev m/d1/data)
echo "- clone into m/: $(ms "$t0" "$t1") ms, device link after $link ms; volmode $(zfs get -H -o value,source volmode "$POOL/m/d1/data" | tr '\t' ' ')"
check "a clone of a volmode=none volume into m/ has its device" [ -e "$(dev m/d1/data)" ]
echo

# --- Many clones of one generation written at once ---------------------------------------------
echo "## $PAR clones of one generation"
echo
for i in $(seq 1 "$PAR"); do zfs create -p "$POOL/m/p$i"; done
t0=$(now)
pids=()
for i in $(seq 1 "$PAR"); do zfs clone "$POOL/v/b/$head@p-$head" "$POOL/m/p$i/data" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || fail "a parallel clone failed"; done
t1=$(now)
for i in $(seq 1 "$PAR"); do wait_dev "m/p$i/data" >/dev/null; done
t2=$(now)
head -c $((PAR_MB * MB)) /dev/urandom > "$DIR/chunk"
t3=$(now)
pids=()
for i in $(seq 1 "$PAR"); do dd if="$DIR/chunk" of="$(dev "m/p$i/data")" bs=1M oflag=direct conv=fsync status=none & pids+=($!); done
for p in "${pids[@]}"; do wait "$p" || fail "a parallel writer failed"; done
t4=$(now)
total=$((PAR * PAR_MB))
echo "- $PAR clones made at once: $(ms "$t0" "$t1") ms, every device link present after $(ms "$t0" "$t2") ms"
echo "- $PAR writers of $PAR_MB MB each, direct and synced, at once: $(ms "$t3" "$t4") ms, $((total * 1000 / ($(ms "$t3" "$t4") + 1))) MB/s in total"
echo "- each clone after its write: used $(prop_mb used m/p1/data) MB; pool $(alloc_mb) MB allocated"
