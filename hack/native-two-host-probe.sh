#!/usr/bin/env bash
# Disposable runner only; no daemon or shared development VM is touched.
set -euo pipefail
[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || exit 2
WORK=$RUNNER_TEMP/two-host-probe
mkdir -p "$WORK" native-logs
exec > >(tee native-logs/two-host-probe.log) 2>&1
qemu_pid=
cleanup() {
  rc=$?
  trap - EXIT
  if [ -n "$qemu_pid" ] && [ "${KEEP_SECOND_HOST:-0}" != 1 ]; then sudo kill "$qemu_pid" 2>/dev/null || true; wait "$qemu_pid" || true; fi
  cp "$WORK/serial.log" native-logs/qemu-serial.log 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
# This runner cannot host the second machine: nothing was tested, a re-run may land on one that can.
gate() {
  echo "ENVIRONMENT GATE: $1"
  [ -z "${GITHUB_STEP_SUMMARY:-}" ] || echo "**ENVIRONMENT GATE, the two-host suites did not run on this runner: $1. Re-run; this is not a suite failure.**" >> "$GITHUB_STEP_SUMMARY"
  exit 78
}
uname -a
lscpu
[ -e /dev/kvm ] || gate 'no /dev/kvm on the runner'
ls -l /dev/kvm
for module in kvm_intel kvm_amd; do
  param=/sys/module/$module/parameters/nested
  [ -f "$param" ] || continue
  echo "nested before: $module $(cat "$param")"
  case "$(cat "$param")" in
    Y|1) ;;
    *)
      # No VMs have been started by this job. Reload only the vendor module.
      { sudo modprobe -r "$module" && sudo modprobe "$module" nested=1; } || gate "cannot enable nesting in $module"
      ;;
  esac
  [ -e /dev/kvm ] || gate "/dev/kvm gone after reloading $module"
  echo "nested after: $module $(cat "$param")"
  case "$(cat "$param")" in Y|1) ;; *) gate "nesting stays off in $module" ;; esac
done
# A stalled mirror cost this job 128 s and 429 s (ADR 0089): each fetch is shown and given up on soon.
apt_bound=(-o Acquire::http::Timeout=20 -o Acquire::Retries=3)
sudo apt-get update -q "${apt_bound[@]}"
sudo apt-get install -y -q "${apt_bound[@]}" qemu-system-x86 qemu-utils cloud-image-utils
fetch() { curl -fsSL "$1" -o "$3"; echo "$2  $3" | sha256sum -c -; }
fetch https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img \
  04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94 "$WORK/base.img"
qemu-img create -f qcow2 -F qcow2 -b "$WORK/base.img" "$WORK/root.qcow2" 30G
ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/host_key"
cat > "$WORK/user-data" <<YAML
#cloud-config
ssh_pwauth: false
disable_root: false
ssh_authorized_keys:
  - $(cat "$WORK/key.pub")
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$WORK/host_key")
  ed25519_public: $(cat "$WORK/host_key.pub")
YAML
printf 'instance-id: two-host-probe\nlocal-hostname: fc2\n' > "$WORK/meta-data"
cloud-localds "$WORK/seed.img" "$WORK/user-data" "$WORK/meta-data"
printf '[127.0.0.1]:2222 %s\n' "$(cat "$WORK/host_key.pub")" > "$WORK/known_hosts"
ssh_opts=(-i "$WORK/key" -p 2222 -o UserKnownHostsFile="$WORK/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=3)
start=$SECONDS
sudo qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 6144 -display none \
  -serial "file:$WORK/serial.log" -monitor none \
  -drive "file=$WORK/root.qcow2,if=virtio,format=qcow2" \
  -drive "file=$WORK/seed.img,if=virtio,format=raw,readonly=on" \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.2:2222-:22,hostfwd=tcp:127.0.0.2:27420-:7420 -device virtio-net-pci,netdev=net0 &
qemu_pid=$!
# Bind parent cleanup to this process incarnation, including setup failures.
awk '{print $22}' "/proc/$qemu_pid/stat" > "$WORK/pid-start"
printf '%s\n' "$qemu_pid" > "$WORK/pid"
ready=0
for _ in $(seq 1 180); do
  if ssh "${ssh_opts[@]}" ubuntu@127.0.0.1 true 2>/dev/null; then ready=1; break; fi
  kill -0 "$qemu_pid" || break
  sleep 1
done
echo "QEMU SSH boot seconds: $((SECONDS-start))"
[ "$ready" = 1 ] || gate 'QEMU failed to boot the second host'
guest_rc=0
ssh "${ssh_opts[@]}" ubuntu@127.0.0.1 'sudo bash -s' <<'GUEST' || guest_rc=$?
set -euo pipefail
uname -a
lscpu
sudo modprobe kvm_intel || true
ls -l /dev/kvm || true
python3 - <<'PY'
import os, fcntl, sys, time
start=time.monotonic()
try:
    kvm=os.open('/dev/kvm',os.O_RDWR)
    print('KVM API version:',fcntl.ioctl(kvm,0xae00,0))
    vm=fcntl.ioctl(kvm,0xae01,0)
    os.close(vm); os.close(kvm)
    print('Nested KVM_CREATE_VM seconds:',time.monotonic()-start)
except OSError as e:
    print('nested KVM unavailable:',e)
    sys.exit(78)
PY
GUEST
[ "$guest_rc" != 78 ] || gate 'nested KVM unavailable inside the second host'
[ "$guest_rc" = 0 ] || exit "$guest_rc"

printf '%s\n' "$qemu_pid" > "$WORK/pid"
# Suite shell adapter: preserve every argument through SSH's command string.
cat > "$WORK/second-host" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
WORK=${RUNNER_TEMP:?}/two-host-probe
printf -v remote '%q ' "$@"
exec ssh -i "$WORK/key" -p 2222 -o UserKnownHostsFile="$WORK/known_hosts" -o StrictHostKeyChecking=yes -o BatchMode=yes ubuntu@127.0.0.1 "sudo $remote"
SH
chmod 700 "$WORK/second-host"
