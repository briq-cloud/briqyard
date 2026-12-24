#!/usr/bin/env python3
"""A seed's clones: their first and later suspends, and the seed and siblings left as they were."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import time

import yaml

from fixture import restart, rendered, seed_config, seeded
from resuspend import CONFIG, IMAGE, emit, failure, guest, interrupt, machine, sample_stop
from resuspend_overhead import woken


def expect(machine_id, command, wanted, what):
    if guest(machine_id, command) != wanted:
        raise RuntimeError(what)


def cell(out, revision, data, jail_base, setting, mib, round_no):
    common = dict(resuspend_diff=setting, mib=mib, round=round_no)
    mode = "tracked_diff" if setting else "full"
    marks = "cat /dev/shm/mark /root/mark"

    def suspend(machine_id, label):
        jail = jail_base / "firecracker" / machine_id.replace("_", "-") / "root"
        sample_stop(out, revision, machine_id, data, jail, mib, round_no, mode, None, label=label)

    with seeded(mib) as seed:
        before = seed.artifacts(jail_base)
        made = []

        def clone(name):
            made.append(seed.clone(f"{name}-{int(setting)}-{mib}-{round_no}"))
            return made[-1]

        try:
            # A sibling running beside the clone, where two of this size and the builder fit.
            sibling = clone("sibling") if mib <= 2048 else None
            if sibling:
                guest(sibling, "echo sibling >/dev/shm/mark; echo sibling >/root/mark; sync")
            first = clone("first")
            guest(first, "echo one >/dev/shm/mark; echo one >/root/mark; sync")
            suspend(first, "clone_first_stop")
            emit(out, kind="clone_wake", ms=woken(first), after="first_stop", **common)
            expect(first, marks, "one\none", "the clone's first suspend lost memory or disk")
            guest(first, "echo two >>/dev/shm/mark; echo two >>/root/mark; sync")
            suspend(first, "clone_later_stop")
            emit(out, kind="clone_wake", ms=woken(first), after="later_stop", **common)
            expect(first, marks, "one\ntwo\none\ntwo", "the clone's later suspend lost memory or disk")
            if sibling:
                expect(sibling, marks, "sibling\nsibling", "a sibling saw another clone's writes")
                suspend(sibling, "sibling_first_stop")
                woken(sibling)
                expect(sibling, marks, "sibling\nsibling", "the sibling's suspend lost memory or disk")
            for machine_id in made:
                machine("rm", machine_id)
            made.clear()
            fresh = clone("fresh")
            expect(fresh, "test ! -e /dev/shm/mark && test ! -e /root/mark && echo pristine", "pristine",
                   "a later clone of the seed saw an earlier clone's writes")
        finally:
            for machine_id in made:
                machine("rm", machine_id)
        if seed.artifacts(jail_base) != before:
            raise RuntimeError("the seed's snapshot changed")
        emit(out, kind="seed_unchanged", memory_sha256=before["mem"][0], state_sha256=before["state"][0],
             siblings=sibling is not None, **common)


def stopped(machine_id):
    machine("stop", machine_id)
    for _ in range(360):
        if json.loads(machine("get", machine_id))["state"] == "stopped":
            return
        time.sleep(0.25)
    raise RuntimeError("stop did not settle")


def restored(out, revision, data, jail_base, setting, round_no):
    """A machine taken back to a named memory snapshot resumes from that snapshot's own file."""
    mib, mode = 2048, "tracked_diff" if setting else "full"
    machine_id = json.loads(machine(
        "run", "--image", IMAGE, "--name", f"restored-{int(setting)}-{round_no}", "--namespace",
        "resuspend-ci", "--memory", str(mib), "--vcpus", "2", "--sleep", "never", "--",
        "sleep", "86400"))["id"]
    root = jail_base / "firecracker" / machine_id.replace("_", "-")

    def restore(snapshot):
        stopped(machine_id)
        machine("snapshot", "restore", machine_id, snapshot)
        machine("start", machine_id)
        machine("wait", "--for", "running", machine_id)

    def identity(path):
        with path.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        attrs = path.stat()
        return digest, attrs.st_ino, attrs.st_mtime_ns, attrs.st_size

    try:
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, "echo kept >/dev/shm/mark")
        snapshot = json.loads(machine("snapshot", "create", "--memory", machine_id))["id"]
        guest(machine_id, "echo after >>/dev/shm/mark")
        restore(snapshot)
        expect(machine_id, "cat /dev/shm/mark", "kept", "the restore did not resume the snapshot")
        memory = root / "snapshots" / f"{snapshot}.mem"
        before = identity(memory)
        guest(machine_id, "echo one >>/dev/shm/mark")
        sample_stop(out, revision, machine_id, data, root / "root", mib, round_no, mode, None,
                    label="restored_snapshot_stop")
        woken(machine_id)
        expect(machine_id, "cat /dev/shm/mark", "kept\none", "the suspend after a restore lost memory")
        if identity(memory) != before:
            raise RuntimeError("the named snapshot changed")
        restore(snapshot)
        expect(machine_id, "cat /dev/shm/mark", "kept", "the named snapshot holds later writes")
        emit(out, kind="restore_unchanged", resuspend_diff=setting, mib=mib, round=round_no,
             memory_sha256=before[0])
    finally:
        machine("rm", machine_id)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, required=True, choices=range(1, 9))
    ap.add_argument("--revision", required=True)
    ap.add_argument("--out", type=Path, required=True)
    # A sealed builder cannot be stopped: two 8 GB shapes exceed this runner's memory.
    ap.add_argument("--sizes", type=int, choices=(2048, 4096), nargs="+", default=(2048, 4096))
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
    data = Path(cfg.get("data_dir", "/var/lib/briqyard"))
    jail_base = Path(cfg.get("jail_dir") or data / "jail")
    with args.out.open("x") as out:
        try:
            for round_no in range(1, args.rounds + 1):
                for setting in ((False, True) if round_no % 2 else (True, False)):
                    restart(rendered(seed_config(dict(cfg, resuspend_diff=setting), args.sizes)))
                    for mib in args.sizes:
                        cell(out, args.revision, data, jail_base, setting, mib, round_no)
                    restored(out, args.revision, data, jail_base, setting, round_no)
            emit(out, kind="complete")
        except Exception as error:
            failure(out, error)
            emit(out, kind="clone_failed",
                 detail=str(error)[:250] if type(error) is RuntimeError else type(error).__name__)
            raise SystemExit("clone fixture failed; see bounded receipt") from None
        finally:
            restart(original)


if __name__ == "__main__":
    main()
