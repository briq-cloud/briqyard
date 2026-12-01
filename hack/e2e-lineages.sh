# Volume lineages on the real pool: clone, publish, pinned readers, delete and crash finish.
echo "== volume lineages"
L="$T-cache"
lineage_create() { # name lineage empty
  "${CURL[@]}" -fsS "${auth[@]}" -H 'Content-Type: application/json' \
    -d "$(jq -n --arg ns "$T" --arg name "$1" --arg lineage "$2" --argjson empty "$3" \
      '{namespace:$ns,name:$name,image:"alpine:3.20",size:{vcpus:1,memory_mb:128},start:false,cmd:["tail","-f","/dev/null"],metadata:{team:"e2e"},volume:{size_gb:1,mount:"/cache",from:{lineage:$lineage,empty:$empty}}}')" \
    "$BRIQYARD_URL/v1/machines" | jq -er .id
}
lineage_json() {
  "${CURL[@]}" -fsS "${auth[@]}" "$BRIQYARD_URL/v1/lineages"
}
lineage_head() {
  lineage_json | jq -r --arg l "$1" '.[] | select(.id == $l) | .head'
}
lineage_explain() {
  briqyard machine get "$1" | jq '{state,error,error_reason,stopped_reason,exit}' >&2
  briqyard machine logs "$1" | tail -20 >&2
}
lineage_start() {
  briqyard machine start "$1" >/dev/null
  for i in $(seq 1 30); do [ "$(briqyard machine get "$1" | jq -r .state)" = running ] && break; sleep 1; done
  [ "$(briqyard machine get "$1" | jq -r .state)" = running ] || { lineage_explain "$1"; return 1; }
}
lineage_clean_stop() {
  briqyard machine exec "$1" -- sync >/dev/null || { lineage_explain "$1"; return 1; }
  briqyard machine stop "$1" >/dev/null
}
L1=$(lineage_create lineage-first "$L" true)
LE=$(lineage_create lineage-expired "$L" false)
check "a missing lineage binds an empty start" '[ "$(briqyard machine get "$L1" | jq -r .volume_from.generation)" = null ] && [ "$(briqyard machine get "$LE" | jq -r .volume_from.reason)" = expired ]'
briqyard machine rm "$LE" >/dev/null
lineage_start "$L1"
briqyard machine exec "$L1" -- sh -c 'echo first > /cache/value; sync' >/dev/null
lineage_clean_stop "$L1"
P1=$(briqyard machine rm "$L1" --publish "$L")
check "publish makes the machine its generation" '[ "$(echo "$P1" | jq -r .published.generation)" = "$L1" ]'
L2=$(lineage_create lineage-second "$L" false)
L3=$(lineage_create lineage-third "$L" false)
check "the lineage lists that head and sequence" '[ "$(lineage_head "$L")" = "$L1" ] && [ "$(echo "$P1" | jq -r .published.seq)" -gt 0 ]'
check "the next machine clones the head" '[ "$(briqyard machine get "$L2" | jq -r .volume_from.generation)" = "$L1" ]'
lineage_start "$L2"
briqyard machine exec "$L2" -- sh -c 'echo second >> /cache/value; sync' >/dev/null
lineage_start "$L3"
lineage_clean_stop "$L2"
P2=$(briqyard machine rm "$L2" --publish "$L")
check "a newer publish has a larger seq" '[ "$(echo "$P2" | jq -r .published.seq)" -gt "$(echo "$P1" | jq -r .published.seq)" ]'
check "a concurrent reader keeps its generation bytes" '[ "$(briqyard machine exec "$L3" -- cat /cache/value)" = first ]'
D=$(briqyard lineage rm "$L" --host "$(briqyard status | jq -r .host_id)")
check "delete reports deleting with a live reader" '[ "$(echo "$D" | jq -r .state)" = deleting ] && [ "$(echo "$D" | jq -r ".readers | join(\",\")")" = "$L3" ]'
briqyard machine rm "$L3" >/dev/null
LIVE_LINEAGES=$(lineage_json | jq -r --arg l "$L" '[.[] | select(.id == $l and .state != "deleted")] | length')
check "the reader's destroy finishes the delete" '[ "$LIVE_LINEAGES" = 0 ]'

# A stopped publisher's disk and intent are moved to the exact post-rename crash state while the
# daemon is down. Starting finishes the publish before tidy, never destroys the promoted disk.
LC=$(lineage_create lineage-crash "$L" true)
lineage_start "$LC"
briqyard machine exec "$LC" -- sh -c 'echo crash > /cache/value; sync' >/dev/null
lineage_clean_stop "$LC"
CONF=/etc/briqyard/config.yaml
POOL=$(sudo sed -n 's/^  pool: //p' $CONF); POOL=${POOL:-byard}
DATA=$(sudo sed -n 's/^data_dir: //p' $CONF); DATA=${DATA:-/var/lib/briqyard}
sudo systemctl stop briqyardd
sudo jq --arg l "$L" '.state = "destroying" | .publishing = $l' "$DATA/state/machines/$LC.json" | sudo tee "$DATA/state/machines/$LC.json.tmp" >/dev/null
sudo mv "$DATA/state/machines/$LC.json.tmp" "$DATA/state/machines/$LC.json"
LC_TEAM=$(sudo jq -r '.metadata.team // ""' "$DATA/state/machines/$LC.json")
sudo mkdir -p "$DATA/state/lineages"
sudo stat -c %U "$DATA/state" | xargs -I{} sudo chown {} "$DATA/state/lineages"
jq -n --arg l "$L" --arg id "$LC" --arg team "$LC_TEAM"   '{id:$l,team:$team,size_gb:1,state:"live",head:null,published_by:{},readers:{},publishing:[$id],floor:null,seq:0}'   | sudo tee "$DATA/state/lineages/$L.json.tmp" >/dev/null
sudo chmod 600 "$DATA/state/lineages/$L.json.tmp"
sudo mv "$DATA/state/lineages/$L.json.tmp" "$DATA/state/lineages/$L.json"
sudo zfs create -p "$POOL/v/$L"
sudo zfs rename "$POOL/m/$LC/data" "$POOL/v/$L/$LC"
sudo systemctl start briqyardd
for i in $(seq 1 60); do briqyard status >/dev/null 2>&1 && break; sleep 1; done
briqyard machine rm "$LC" >/dev/null
check "startup finishes a publish interrupted after rename" '[ "$(lineage_head "$L")" = "$LC" ]'
check "the resumed generation is sealed without a device" '[ "$(sudo zfs list -H -t snapshot -o name -r "$POOL/v/$L/$LC")" = "$POOL/v/$L/$LC@p-$LC" ] && [ "$(sudo zfs get -H -o value volmode "$POOL/v/$L/$LC")" = none ]'
briqyard lineage rm "$L" --host "$(briqyard status | jq -r .host_id)" >/dev/null
