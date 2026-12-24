#!/usr/bin/env python3
"""Cut only the disposable daemon, holding the ordinary suspend at known phases."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time

import yaml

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


def daemon_pid():
    return int(run("systemctl", "show", "-P", "MainPID", "briqyardd").strip())


def service_ready(old_pid):
    deadline = time.monotonic() + 220
    while time.monotonic() < deadline:
        try:
            if daemon_pid() not in (0, old_pid):
                run("briqyard", "status", timeout=3)
                return
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            pass
        time.sleep(0.1)
    raise RuntimeError("replacement daemon did not become ready")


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
                        if fault == "hung":
                            signal.pidfd_send_signal(vmm, signal.SIGSTOP)
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                        if fault == "vmm":
                            signal.pidfd_send_signal(vmm, signal.SIGKILL)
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


def cell(out, base, case, index):
    phase, _, fault = case.partition("+")
    machine_id = json.loads(machine(
        "run", "--image", IMAGE, "--name", f"interrupt-{index}", "--namespace", "resuspend-ci",
        "--memory", "2048", "--vcpus", "2", "--volume", "1G:/data", "--sleep", "never",
        "--", "sleep", "86400",
    ))["id"]
    record = base / f"{machine_id}.json"
    try:
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, "echo old > /dev/shm/mark; echo old > /data/mark; sync")
        stop(machine_id)
        machine("start", machine_id)
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, "test \"$(cat /dev/shm/mark)\" = old; echo new >> /dev/shm/mark; "
              "echo new >> /data/mark; sync")
        prior = json.loads(record.read_bytes())
        emit(out, kind="cell", phase=phase, fault=fault)
        with cut_socket() as server:
            cut(out, server, machine_id, phase, fault, record)
        recovered = json.loads(record.read_bytes())
        if phase in BEFORE_COMMIT and fault:
            # No suspend committed and no guest to resume: the memory is gone, the disk is not.
            if recovered["suspended"] or recovered["state"] != "stopped" or recovered["pid"] != 0:
                raise RuntimeError("lost guest was not settled as a plain stop")
            machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
            if guest(machine_id, "test ! -e /dev/shm/mark; cat /data/mark") != "old\nnew":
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
        if guest(machine_id, "cat /dev/shm/mark /data/mark") != "old\nnew\nold\nnew":
            raise RuntimeError("interruption lost or rolled back guest memory or disk")
        emit(out, kind="verified", phase=phase, fault=fault,
             kept="live" if phase in BEFORE_COMMIT else "snapshot",
             same_pid=recovered["pid"] == prior["pid"], memory=True, disk=True)
    finally:
        machine("rm", machine_id)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--phase", choices=PHASES + FAULTS, nargs="+", default=PHASES + FAULTS)
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device()):
        ap.error("requires a disposable GitHub-hosted KVM fixture")
    cfg = yaml.safe_load(CONFIG.read_bytes())
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token") or cfg.get("resuspend_diff") is not True:
        ap.error("requires the isolated loopback fixture with tracked Diff enabled")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupt)
    base = Path(cfg.get("data_dir", "/var/lib/briqyard")) / "state/machines"
    with args.out.open("x") as out:
        failed = False
        for index, phase in enumerate(args.phase):
            try:
                cell(out, base, phase, index)
            except Exception as error:
                failure(out, error)
                emit(out, kind="phase_failed", phase=phase,
                     detail=str(error)[:200] if type(error) is RuntimeError else type(error).__name__)
                failed = True
        if failed:
            raise SystemExit("interruption fixture failed; see bounded receipt")
        emit(out, kind="complete")


if __name__ == "__main__":
    main()
