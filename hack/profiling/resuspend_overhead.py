#!/usr/bin/env python3
"""Cost of dirty tracking: the same guest work, cold boots and seed clones with resuspend_diff off and on."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import time
import urllib.request

import yaml

from resuspend import CONFIG, IMAGE, emit, failure, guest, interrupt, machine, ms, run, sample_stop, stop
from resuspend_interrupt import daemon_pid, service_ready


TOKEN = "resuspend-ci"
API = "http://127.0.0.1:7420/v1"
SEED_IMAGE = "docker.io/library/alpine@sha256:85f2b723e106c34644cd5851d7e81ee87da98ac54672b29947c052a45d31dc2f"
SEED_CONFIG = "sha256:706db57fb2063f39f69632c5b5c9c439633fda35110e65587c5d85553fd1cc38"
SEED_SIZE = {"vcpus": 2, "memory_mb": 2048}
NAMESPACE = "resuspend-ci"
PASSES = 8
# Every pass rewrites the same tmpfs pages: the first allocates them, the rest find them mapped.
WORKLOAD = """
dd if=/dev/urandom of=/dev/shm/seed bs=1M count=64 2>/dev/null
pass=0
while [ $pass -lt {passes} ]; do
  read start _ </proc/uptime
  i=0
  while [ $i -lt {chunks} ]; do
    dd if=/dev/shm/seed of=/dev/shm/load bs=1M seek=$((i * 64)) conv=notrunc 2>/dev/null
    i=$((i + 1))
  done
  read end _ </proc/uptime
  echo "$start $end"
  pass=$((pass + 1))
done
sha256sum /dev/shm/load >/dev/shm/load.sum
"""
# Read after the restore, so the device, not the guest CPU, fills these pages of the cache.
DEVICE_WRITES = """
dd if=/dev/urandom of=/data/blob bs=1M count=256 2>/dev/null
sync
sha256sum /data/blob >/dev/shm/blob.sum
echo 3 >/proc/sys/vm/drop_caches
cat /data/blob >/dev/null
"""


def api(method, path, body=None):
    request = urllib.request.Request(
        API + path, method=method, data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        data = response.read()
    return json.loads(data) if data else None


def configure(base, setting):
    cfg = dict(base)
    cfg["resuspend_diff"] = setting
    cfg["token"] = TOKEN
    init = hashlib.sha256(Path(cfg["init"]).read_bytes()).hexdigest()
    cfg["templates"] = {"enabled": True, "init_ready_init_sha256": init, "sandbox_recipes": [
        {"image": SEED_IMAGE, "image_config_digest": SEED_CONFIG, "init_sha256": init,
         "size": SEED_SIZE, "volume_gb": 0}]}
    prior = daemon_pid()
    CONFIG.write_text(yaml.safe_dump(cfg, sort_keys=False).replace("  host_ports:\n  - 9443\n", "  host_ports: [9443]\n"))
    run("systemctl", "restart", "briqyardd")
    service_ready(prior)


def booted(*args):
    start = time.monotonic()
    machine_id = json.loads(machine(*args))["id"]
    machine("wait", "--for", "running", machine_id)
    guest(machine_id, "true")
    return machine_id, ms(start)


def woken(machine_id):
    start = time.monotonic()
    machine("start", machine_id)
    machine("wait", "--for", "running", machine_id)
    guest(machine_id, "true")
    return ms(start)


def cell(out, revision, data, jail_base, setting, mib, round_no):
    common = dict(resuspend_diff=setting, mib=mib, round=round_no)
    machine_id, cold_ms = booted(
        "run", "--image", IMAGE, "--name", "overhead", "--namespace", NAMESPACE, "--memory", str(mib),
        "--vcpus", "2", "--volume", "1G:/data", "--sleep", "never", "--", "sleep", "86400")
    try:
        emit(out, kind="cold_boot", ms=cold_ms, **common)
        stop(machine_id)
        emit(out, kind="wake", ms=woken(machine_id), **common)
        load_mib = mib // 4
        times = guest(machine_id, WORKLOAD.format(passes=PASSES, chunks=load_mib // 64)).splitlines()
        seconds = [round(float(end) - float(start), 2) for start, end in (line.split() for line in times)]
        if len(seconds) != PASSES:
            raise RuntimeError("guest did not report every write pass")
        emit(out, kind="writes", load_mib=load_mib, first_pass_s=seconds[0], later_passes_s=seconds[1:], **common)
        guest(machine_id, DEVICE_WRITES)
        jail = jail_base / "firecracker" / machine_id.replace("_", "-") / "root"
        sample_stop(out, revision, machine_id, data, jail, mib, round_no,
                    "tracked_diff" if setting else "full_dirty", None)
        wake_ms = woken(machine_id)
        guest(machine_id, "sha256sum -cs /dev/shm/load.sum && sha256sum -cs /dev/shm/blob.sum")
        emit(out, kind="verified", wake_ms=wake_ms, dirty_mib=load_mib, device_written_mib=256, **common)
    finally:
        machine("rm", machine_id)


def seed_clones(out, setting, round_no, clones):
    body = {"namespace": NAMESPACE, "image": SEED_IMAGE, "size": SEED_SIZE, "sleep": "never", "start": True}
    builder = api("POST", "/machines", dict(body, name="seed-builder", egress={"mode": "none"},
                                            template_build="sandbox-ready-v1"))["id"]
    try:
        api("POST", f"/machines/{builder}/wait?for=running&timeout=120")
        sealed = api("POST", f"/machines/{builder}/snapshots", {"memory": True, "template": True})
        for index in range(clones):
            name = f"seed-clone-{int(setting)}-{round_no}-{index}"
            start = time.monotonic()
            clone = api("POST", "/machines", dict(
                body, name=name, cmd=["/bin/sh", "-ec", "sleep infinity"],
                sandbox_seed={"machine_id": builder, "snapshot": sealed["id"],
                              "generation": sealed["clone_generation"], "request_id": name}))["id"]
            try:
                api("POST", f"/machines/{clone}/wait?for=running&timeout=120")
                if guest(clone, "echo sealed") != "sealed":
                    raise RuntimeError("seed clone did not answer")
                emit(out, kind="seed_clone", ms=ms(start), resuspend_diff=setting, round=round_no,
                     mib=SEED_SIZE["memory_mb"])
            finally:
                machine("rm", clone)
    finally:
        machine("rm", builder)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, required=True, choices=range(1, 9))
    ap.add_argument("--revision", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sizes", type=int, choices=(2048, 4096, 8192), nargs="+", default=(2048, 4096, 8192))
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device()):
        ap.error("requires a disposable GitHub-hosted KVM fixture")
    original = CONFIG.read_bytes()
    cfg = yaml.safe_load(original)
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token") or cfg.get("balloon", {}).get("enabled") is not False:
        ap.error("requires the isolated loopback fixture without a balloon")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupt)
    os.environ["BRIQYARD_TOKEN"] = TOKEN
    data = Path(cfg.get("data_dir", "/var/lib/briqyard"))
    jail_base = Path(cfg.get("jail_dir") or data / "jail")
    with args.out.open("x") as out:
        try:
            for round_no in range(1, args.rounds + 1):
                for setting in ((False, True) if round_no % 2 else (True, False)):
                    configure(cfg, setting)
                    for mib in args.sizes:
                        cell(out, args.revision, data, jail_base, setting, mib, round_no)
                    seed_clones(out, setting, round_no, clones=3)
            emit(out, kind="complete")
        except Exception as error:
            failure(out, error)
            emit(out, kind="overhead_failed",
                 detail=str(error)[:250] if type(error) is RuntimeError else type(error).__name__)
            raise SystemExit("overhead fixture failed; see bounded receipt") from None
        finally:
            prior = daemon_pid()
            CONFIG.write_bytes(original)
            run("systemctl", "restart", "briqyardd")
            service_ready(prior)


if __name__ == "__main__":
    main()
