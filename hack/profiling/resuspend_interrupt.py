#!/usr/bin/env python3
"""Cut only the disposable daemon, holding the ordinary suspend at known phases."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import time

import yaml

from fixture import daemon_pid, rendered, restart, seed_config, seeded, service_ready
from resuspend import CONFIG, IMAGE, emit, failure, guest, interrupt, machine, run, stop


CUT_SOCKET = Path("/run/briqyard-resuspend-test.sock")
PHASES = (
    "before_intent", "intent_synced", "before_pause", "paused", "cloned",
    "diff_submitted", "diff_synced", "state_renamed", "memory_renamed",
    "pair_synced", "before_record", "record_renamed", "record_accepted",
    "vmm_exited", "stopped_record", "failed_record_save",
)
BEFORE_COMMIT = set(PHASES[:11]) | {"failed_record_save"}
# The same cut with the VMM lost too (killed) or unresponsive (stopped) when the daemon dies.
FAULTS = (
    "paused+vmm", "memory_renamed+vmm", "before_record+vmm", "record_renamed+vmm",
    "record_accepted+vmm", "paused+hung", "record_accepted+hung",
)


@contextlib.contextmanager
def cut_socket():
    with socket.socket(socket.AF_UNIX) as server:
        server.settimeout(1)
        server.bind(str(CUT_SOCKET))
        try:
            CUT_SOCKET.chmod(0o600)
            server.listen(4)
            yield server
        finally:
            CUT_SOCKET.unlink()


def cut(out, server, machine_id, phase, fault, record):
    pid = daemon_pid()
    if pid <= 1:
        raise RuntimeError("no daemon process to qualify")
    temp = record.with_suffix(".json.tmp")
    refused_save = phase == "failed_record_save"
    blocked = False
    crashed = False
    saw_refusal = False
    with contextlib.ExitStack() as stack:
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        vmm = os.pidfd_open(json.loads(record.read_bytes())["pid"])
        stack.callback(os.close, vmm)
        child = subprocess.Popen(
            ("briqyard", "machine", "stop", "--suspend", machine_id),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline:
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    if (saw_refusal or phase != "stopped_record") and child.poll() is not None:
                        break
                    continue
                with conn, conn.makefile("rb") as req:
                    conn.settimeout(4)
                    expected = req.readline(256).decode().strip().split()
                    if len(expected) != 2 or expected[0] != machine_id:
                        raise RuntimeError("unexpected interrupt phase notification")
                    seen = expected[1]
                    if refused_save:
                        if seen == "before_record":
                            temp.mkdir(mode=0o700)
                            blocked = True
                        elif seen == "record_failed" and blocked:
                            temp.rmdir()
                            blocked = False
                            saw_refusal = True
                    elif seen == phase:
                        persisted = json.loads(record.read_bytes())
                        if bool(persisted["suspended"]) == (phase in BEFORE_COMMIT):
                            raise RuntimeError("published record disagrees with cut phase")
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        if fault:
                            # A parent's death continues a stopped orphan, so the VMM is only
                            # touched once the daemon has exited.
                            if not select.select([fd], [], [], 10)[0]:
                                raise RuntimeError("killed daemon did not exit")
                            signal.pidfd_send_signal(vmm, signal.SIGKILL if fault == "vmm" else signal.SIGSTOP)
                        crashed = True
                        emit(out, kind="phase_interrupted", phase=phase, fault=fault,
                             persisted_state=persisted["state"], suspended=persisted["suspended"])
                        break
                    conn.sendall(b"x")
            if refused_save:
                if not saw_refusal or child.wait(timeout=25) == 0:
                    raise RuntimeError("real suspended-record save failure was not returned")
            elif not crashed:
                raise RuntimeError("requested phase was never reached")
            else:
                child.wait(timeout=10)
                service_ready(pid)
        finally:
            if blocked:
                temp.rmdir()
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


def closed_barrier():
    said = run("journalctl", "--output", "cat", f"_PID={daemon_pid()}")
    return next((line for line in said.splitlines() if "recovery barrier unresolved" in line), None)


def reopen_barrier(out, phase, fault):
    """A daemon that starts while a killed VMM is still exiting closes spawning until its next
    start. Recorded, then given that start the same way, by a crash."""
    line = closed_barrier()
    if line is None:
        return
    emit(out, kind="barrier_closed", phase=phase, fault=fault, line=line[:400])
    pid = daemon_pid()
    run("systemctl", "reset-failed", "briqyardd")
    os.kill(pid, signal.SIGKILL)
    service_ready(pid)
    if closed_barrier() is not None:
        raise RuntimeError("recovery barrier stayed closed after another start")


def cell(out, base, jail_base, case, index, seed):
    phase, _, fault = case.partition("+")
    if seed:
        # The cut lands on the clone's first suspend, whose base is the seed's shared memory.
        machine_id, disk = seed.clone(f"interrupt-clone-{index}"), "/root/mark"
    else:
        disk = "/data/mark"
        machine_id = json.loads(machine(
            "run", "--image", IMAGE, "--name", f"interrupt-{index}", "--namespace", "resuspend-ci",
            "--memory", "2048", "--vcpus", "2", "--volume", "1G:/data", "--sleep", "never",
            "--", "sleep", "86400",
        ))["id"]
    record = base / f"{machine_id}.json"
    try:
        # The cuts come faster than the unit's crash-loop bound of five starts in ten seconds.
        run("systemctl", "reset-failed", "briqyardd")
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, f"echo old > /dev/shm/mark; echo old > {disk}; sync")
        if not seed:
            stop(machine_id)
            machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
        guest(machine_id, "test \"$(cat /dev/shm/mark)\" = old; echo new >> /dev/shm/mark; "
              f"echo new >> {disk}; sync")
        prior = json.loads(record.read_bytes())
        emit(out, kind="cell", phase=phase, fault=fault)
        with cut_socket() as server:
            cut(out, server, machine_id, phase, fault, record)
        if fault:
            reopen_barrier(out, phase, fault)
        recovered = json.loads(record.read_bytes())
        root = jail_base / "firecracker" / machine_id.replace("_", "-") / "root"
        if (root / ".resuspend-diff").exists():
            raise RuntimeError("recovery left the scratch copy of the guest's memory")
        if phase in BEFORE_COMMIT and fault:
            # No suspend committed and no guest to resume: the memory is gone, the disk is not.
            if recovered["suspended"] or recovered["pid"] == prior["pid"]:
                raise RuntimeError("lost guest was not ended without a suspend")
            if fault == "hung":
                # Ended by the daemon, so stopped by the host: a sleep-never machine boots again.
                if recovered["stopped_reason"] != "host":
                    raise RuntimeError(f"unresumable guest recorded as {recovered['stopped_reason']}")
            else:
                if recovered["state"] != "stopped":
                    raise RuntimeError(f"lost guest left {recovered['state']}")
                machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
            if guest(machine_id, f"test ! -e /dev/shm/mark; cat {disk}") != "old\nnew":
                raise RuntimeError("interruption lost the disk or loaded an uncommitted memory image")
            emit(out, kind="verified", phase=phase, fault=fault, kept="disk", same_pid=False,
                 memory=False, disk=True)
            return
        if phase in BEFORE_COMMIT:
            if recovered["suspended"] or recovered["state"] != "running" or recovered["pid"] != prior["pid"]:
                raise RuntimeError("pre-commit interruption did not keep the original live VM")
        else:
            if not recovered["suspended"] or recovered["state"] != "stopped" or recovered["pid"] != 0:
                raise RuntimeError("post-commit interruption did not keep the new suspended pair")
            machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
        if guest(machine_id, f"cat /dev/shm/mark {disk}") != "old\nnew\nold\nnew":
            raise RuntimeError("interruption lost or rolled back guest memory or disk")
        emit(out, kind="verified", phase=phase, fault=fault,
             kept="live" if phase in BEFORE_COMMIT else "snapshot",
             same_pid=recovered["pid"] == prior["pid"], memory=True, disk=True)
    except Exception:
        # Before the cleanup, which may fail for the same reason and hide this one.
        lines = run("journalctl", "--unit", "briqyardd", "--output", "cat", "--since", "-3min").splitlines()
        said = [line[:400] for line in lines if '"ERROR"' in line or '"WARN"' in line]
        unit = run("systemctl", "show", "-P", "Result", "briqyardd").strip()
        emit(out, kind="daemon_said", phase=case, unit=unit, lines=said[-6:])
        raise
    finally:
        try:
            machine("rm", machine_id)
        except subprocess.CalledProcessError as error:
            emit(out, kind="cleanup_failed", phase=case, stderr=error.stderr[-200:])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--phase", choices=PHASES + FAULTS, nargs="+", default=PHASES + FAULTS)
    ap.add_argument("--seed", action="store_true", help="cut a seed clone instead of an image machine")
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device()):
        ap.error("requires a disposable GitHub-hosted KVM fixture")
    cfg = yaml.safe_load(CONFIG.read_bytes())
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token") or cfg.get("resuspend_diff") is not True:
        ap.error("requires the isolated loopback fixture with tracked Diff enabled")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupt)
    data = Path(cfg.get("data_dir", "/var/lib/briqyard"))
    base = data / "state/machines"
    jail_base = Path(cfg.get("jail_dir") or data / "jail")
    original = CONFIG.read_bytes()
    with args.out.open("x") as out:
        failed = False
        try:
            if args.seed:
                restart(rendered(seed_config(cfg, (2048,))))
            with seeded(2048) if args.seed else contextlib.nullcontext() as seed:
                before = seed.artifacts(jail_base) if seed else None
                for index, phase in enumerate(args.phase):
                    try:
                        cell(out, base, jail_base, phase, index, seed)
                    except Exception as error:
                        failure(out, error)
                        emit(out, kind="phase_failed", phase=phase,
                             detail=str(error)[:200] if type(error) is RuntimeError else type(error).__name__)
                        failed = True
                if seed:
                    if seed.artifacts(jail_base) != before:
                        raise RuntimeError("the seed's snapshot changed")
                    emit(out, kind="seed_unchanged", memory_sha256=before["mem"][0])
        finally:
            if args.seed:
                restart(original)
        if failed:
            raise SystemExit("interruption fixture failed; see bounded receipt")
        emit(out, kind="complete")


if __name__ == "__main__":
    main()
