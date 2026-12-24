#!/usr/bin/env python3
"""Wake a candidate-produced ordinary snapshot with the published daemon on native CI."""

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import signal
import tempfile
import time

import yaml

from fixture import daemon_pid, rendered, restart, seed_config, seeded, service_ready
from resuspend import CONFIG, IMAGE, emit, guest, interrupt, machine, ms, run, sample_stop, stop


DAEMON = Path("/usr/local/bin/briqyardd")


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def install(binary, config):
    prior = daemon_pid()
    run("systemctl", "stop", "briqyardd")
    run("install", "-m", "0755", str(binary), str(DAEMON))
    CONFIG.write_bytes(config)
    run("systemctl", "start", "briqyardd")
    service_ready(prior)
    pid = daemon_pid()
    if sha(Path(f"/proc/{pid}/exe")) != sha(binary):
        raise RuntimeError("service did not run the requested daemon executable")


def check(out, cfg, original, candidate, previous, revision, seed):
    if run(str(previous), "--version").split()[-1].split("+")[0] != "0.2.33":
        raise RuntimeError("rollback binary is not the published 0.2.33 daemon")
    data = Path(cfg.get("data_dir", "/var/lib/briqyard"))
    jail_base = Path(cfg.get("jail_dir") or data / "jail")
    fc = Path(cfg["firecracker"])
    firecracker_digest = sha(fc)
    before = seed.artifacts(jail_base) if seed else None
    if seed:
        # A clone's first suspend: the pair this head wrote over a reflink of the seed's memory.
        machine_id, disk = seed.clone("rollback"), "/root/mark"
    else:
        disk = "/data/mark"
        machine_id = json.loads(machine(
            "run", "--image", IMAGE, "--name", "rollback", "--namespace", "resuspend-ci",
            "--memory", "2048", "--vcpus", "2", "--volume", "1G:/data", "--sleep", "never",
            "--", "sleep", "86400",
        ))["id"]
    jail = jail_base / "firecracker" / machine_id.replace("_", "-") / "root"
    record = data / "state/machines" / f"{machine_id}.json"
    switched = False
    try:
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, f"echo before > /dev/shm/mark; echo before > {disk}; sync")
        if not seed:
            stop(machine_id)
            machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
        guest(machine_id, f"echo after >> /dev/shm/mark; echo after >> {disk}; sync")
        sample_stop(out, revision, machine_id, data, jail, 2048, 1, "tracked_diff", None)
        state = json.loads(record.read_bytes())
        if state["state"] != "stopped" or not state["suspended"] or "resuspend_intent" in state:
            raise RuntimeError("candidate did not settle an ordinary suspended record")
        boot_count = state["boots"]
        pair = {name: sha(jail / name) for name in ("snap.state", "snap.mem")}
        old_cfg = {key: val for key, val in cfg.items() if key != "resuspend_diff"}
        switched = True
        install(previous, yaml.safe_dump(old_cfg, sort_keys=False).encode())
        if firecracker_digest != sha(fc) or pair != {name: sha(jail / name) for name in pair}:
            raise RuntimeError("rollback changed the checked Firecracker or snapshot before wake")
        start = time.monotonic()
        machine("start", machine_id)
        machine("wait", "--for", "running", machine_id)
        if guest(machine_id, f"cat /dev/shm/mark {disk}") != "before\nafter\nbefore\nafter":
            raise RuntimeError("published daemon did not resume candidate memory and disk")
        wake = ms(start)
        running = json.loads(record.read_bytes())
        if running["boots"] != boot_count or any((jail / name).exists() for name in pair):
            raise RuntimeError("rollback wake did not consume the pair as a memory resume")
        if seed and seed.artifacts(jail_base) != before:
            raise RuntimeError("the seed's snapshot changed")
        emit(out, kind="rollback_verified", seed_clone=bool(seed), source_commit=revision, previous_version="0.2.33",
             candidate_sha256=sha(candidate), previous_sha256=sha(previous),
             firecracker_sha256=firecracker_digest, file_sha256=pair,
             wake_ms=wake, ram=True, disk=True, cold_boot=False)
    finally:
        try:
            if switched:
                install(candidate, original)
        finally:
            machine("rm", machine_id)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--previous", type=Path, required=True)
    ap.add_argument("--revision", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--seed", action="store_true", help="roll back over a seed clone's suspend")
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device()):
        ap.error("requires a disposable GitHub-hosted KVM fixture")
    original = CONFIG.read_bytes()
    cfg = yaml.safe_load(original)
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token") or cfg.get("resuspend_diff") is not True:
        ap.error("requires an isolated loopback fixture with tracked Diff enabled")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupt)
    with args.out.open("x") as out, tempfile.TemporaryDirectory() as tmp:
        candidate = Path(tmp) / "briqyardd"
        run("install", "-m", "0755", str(DAEMON), str(candidate))
        try:
            fixture = original
            if args.seed:
                cfg = seed_config(cfg, (2048,))
                fixture = rendered(cfg)
                restart(fixture)
            with seeded(2048) if args.seed else contextlib.nullcontext() as seed:
                check(out, cfg, fixture, candidate, args.previous, args.revision, seed)
        except Exception as error:
            emit(out, kind="failure", seed_clone=args.seed,
                 error=str(error)[:250] if type(error) is RuntimeError else type(error).__name__)
            raise SystemExit("rollback fixture failed; see bounded receipt") from None
        finally:
            if args.seed:
                restart(original)


if __name__ == "__main__":
    main()
