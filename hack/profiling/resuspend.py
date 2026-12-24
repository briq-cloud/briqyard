#!/usr/bin/env python3
"""Measure durable suspend on a disposable GitHub-hosted briqyard installation."""

import argparse
import contextlib
import hashlib
import json
import mmap
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import threading
import time
import traceback

import yaml

from suspend import summarize


IMAGE = "alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
CONFIG = Path("/etc/briqyard/config.yaml")
PROFILE = Path("/etc/briqyard/briqyardd.env")
MODES = ["baseline", "read_before_stop", "populate_before_stop", "read_after_wake"]
MIB = 1024**2
ZFS_READ_PROBES = ("zpl_read_folio", "zpl_readpage")


def run(*argv, timeout=900):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout).stdout


def machine(*args):
    return run("briqyard", "machine", *args)


def guest(machine_id, command):
    return machine("exec", "--no-wake", machine_id, "--", "sh", "-ec", command).strip()


def emit(out, **row):
    out.write(json.dumps(row, separators=(",", ":")) + "\n")
    out.flush()


def ms(start):
    return round((time.monotonic() - start) * 1000, 3)


def memory_stats(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    io = dict(line.split(":", 1) for line in (proc / "io").read_text().splitlines())
    host = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return dict(major=int(fields[9]), minor=int(fields[7]), read_bytes=int(io["read_bytes"]),
                rss_kib=int(status["VmRSS"].split()[0]), file_kib=int(status["RssFile"].split()[0]),
                available_kib=int(host["MemAvailable"].split()[0]))


def prefetch(fd, mode, out, mib, round_no):
    start = time.monotonic()
    size = os.fstat(fd).st_size
    if mode == "populate_before_stop":
        with mmap.mmap(fd, 0, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ) as region:
            region.madvise(22)  # MADV_POPULATE_READ (Linux 5.14+)
    else:
        offset = 0
        while offset < size:
            data = os.pread(fd, 4 * MIB, offset)
            if not data:
                raise RuntimeError("short sequential read")
            offset += len(data)
    emit(out, kind="prefetch", mode=mode, mib=mib, round=round_no, bytes=size, elapsed_ms=ms(start))


def fault_sampler(pid, samples, done):
    while not done.wait(0.02):
        try:
            samples.append(memory_stats(pid))
        except (KeyError, ProcessLookupError, FileNotFoundError):
            return


def stop(machine_id):
    machine("stop", "--suspend", machine_id)
    for _ in range(2400):
        if json.loads(machine("get", machine_id))["state"] == "stopped":
            return
        time.sleep(0.25)
    raise RuntimeError("suspend did not settle")


def syscall_times(trace):
    totals = {}
    pattern = re.compile(r"\b(write|writev|pwrite64|pwritev|pwritev2|fsync|fdatasync)\("
                         r"\d+<[^>]+/(snap\.mem|snap\.state|root|data)>.*\s<([\d.]+)>$")
    for line in trace.read_text().splitlines():
        match = pattern.search(line)
        if match:
            call, path, elapsed = match.groups()
            group = "sync" if call in ("fsync", "fdatasync") else "write_including_faults"
            key = f"{path}_{group}_us"
            totals[key] = totals.get(key, 0) + round(float(elapsed) * 1_000_000)
    return totals


def traced_syscalls(trace_prefix):
    totals = {}
    for path in trace_prefix.parent.glob(f"{trace_prefix.name}.*"):
        for field, value in syscall_times(path).items():
            totals[field] = totals.get(field, 0) + value
    if not {"snap.mem_write_including_faults_us", "snap.mem_sync_us"} <= totals.keys():
        raise RuntimeError("trace did not identify memory write and sync")
    return totals


@contextlib.contextmanager
def zfs_reads(pid, tmp, times):
    probe = subprocess.run(("bpftrace", "-l", "kprobe:zpl_*"), check=True, text=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15).stdout.splitlines()
    symbols = {line.rsplit(":", 1)[-1]: line.removeprefix("kprobe:")
               for line in probe if line.startswith("kprobe:")}
    mapped = next((symbols[name] for name in ZFS_READ_PROBES if name in symbols), None)
    if mapped is None:
        raise RuntimeError("ZFS did not expose a mapped-read probe")
    probes = {"mapped_read": mapped, "file_write": symbols.get("zpl_iter_write"),
              "file_sync": symbols.get("zpl_fsync")}
    program = 'BEGIN { printf("ready\\n"); }\n'
    for label, symbol in probes.items():
        if symbol:
            program += f'''
                kprobe:{symbol} /pid == {pid}/ {{ @start_{label}[tid] = nsecs; }}
                kretprobe:{symbol} /@start_{label}[tid]/ {{
                    @{label}_ns = sum(nsecs - @start_{label}[tid]);
                    @{label}_count = count(); delete(@start_{label}[tid]);
                }}
                END {{ clear(@start_{label}); }}
            '''
    path = Path(tmp) / "mapped-reads"
    with path.open("w") as raw:
        proc = subprocess.Popen(("bpftrace", "-q", "-B", "line", "-e", program),
                                stdout=raw, stderr=subprocess.DEVNULL)
        try:
            for _ in range(300):
                if path.read_text().startswith("ready\n"):
                    break
                if proc.poll() is not None:
                    raise RuntimeError("could not attach mapped-read probe")
                time.sleep(0.02)
            else:
                raise RuntimeError("mapped-read probe did not attach")
            yield
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
    values = dict(re.findall(r"^@([a-z_]+): (\d+)$", path.read_text(), re.M))
    for label, symbol in probes.items():
        if symbol:
            times[f"zfs_{label}_us"] = int(values.get(f"{label}_ns", "0")) // 1000
            times[f"zfs_{label}_calls"] = int(values.get(f"{label}_count", "0"))


def sample_stop(out, revision, machine_id, data_dir, jail, mib, round_no, mode, wake_ms, label=None):
    pid = json.loads((data_dir / "state/machines" / f"{machine_id}.json").read_text())["pid"]
    first = memory_stats(pid)
    samples = [first]
    done = threading.Event()
    sampler = threading.Thread(target=fault_sampler, args=(pid, samples, done), daemon=True)
    syscalls = {}
    with tempfile.TemporaryDirectory() as tmp:
        trace = Path(tmp) / "syscalls"
        tracer = None
        if round_no == 0:
            tracer = subprocess.Popen(("strace", "-ff", "-qq", "-ttt", "-T", "-y", "-s", "0",
                                       "-e", "trace=write,writev,pwrite64,pwritev,pwritev2,fsync,fdatasync",
                                       "-p", str(pid), "-o", str(trace)), stderr=subprocess.DEVNULL)
            try:
                for _ in range(200):
                    status = (Path("/proc") / str(pid) / "status").read_text()
                    if re.search(rf"^TracerPid:\s+{tracer.pid}$", status, re.M):
                        break
                    if tracer.poll() is not None:
                        raise RuntimeError("could not attach syscall tracer")
                    time.sleep(0.01)
                else:
                    raise RuntimeError("syscall tracer did not attach")
            except BaseException:
                tracer.terminate()
                tracer.wait(timeout=5)
                raise
        try:
            probe = zfs_reads(pid, tmp, syscalls) if tracer is not None else contextlib.nullcontext()
            with probe:
                since = int(time.time())
                sampler.start()
                start = time.monotonic()
                try:
                    stop(machine_id)
                    stop_ms = ms(start)
                finally:
                    done.set()
                    sampler.join(timeout=5)
        finally:
            if tracer is not None:
                if tracer.poll() is None:
                    tracer.send_signal(signal.SIGINT)
                tracer.wait(timeout=5)
        if tracer is not None:
            emit(out, kind="mapped_trace", mib=mib, mode=mode, **syscalls)
            try:
                syscalls.update(traced_syscalls(trace))
            except RuntimeError:
                emit(out, kind="syscall_trace_unclassified", mib=mib, mode=mode)

    logs = run("journalctl", "--unit", "briqyardd", "--since", f"@{since}", "--output", "cat")
    profile = summarize(logs.splitlines(), machine_id, pid, revision)
    stages = {
        (s["operation"], s["stage"]): s["elapsed_us"]
        for s in profile["stages"] if s["completed"]
    }
    emit(out, kind="profile", mib=mib, round=round_no, mode=mode, stop_ms=stop_ms,
         stages=profile["stages"], **syscalls)
    diff_us = stages.get(("snapshot_durable", "diff"))
    if mode == "cold" and diff_us is not None:
        raise RuntimeError("cold stop unexpectedly used Diff")
    if mode == "tracked_diff" and diff_us is None:
        raise RuntimeError("restored stop did not complete a durable Diff")
    mem = (jail / "snap.mem").stat()
    if mem.st_size != mib * MIB:
        raise RuntimeError("snapshot did not capture configured memory size")
    emit(out, kind="sample", mib=mib, round=round_no, mode=mode, label=label, stop_ms=stop_ms, wake_ms=wake_ms,
         traced=round_no == 0,
         pause_us=stages["snapshot_durable", "pause"], create_us=stages["snapshot_durable", "create"],
         diff_us=diff_us,
         record_us=stages["suspend", "record_suspended"], park_us=stages["suspend", "kill_to_notify"],
         major_fault_delta=samples[-1]["major"] - first["major"],
         minor_fault_delta=samples[-1]["minor"] - first["minor"],
         process_read_bytes_delta=samples[-1]["read_bytes"] - first["read_bytes"],
         peak_rss_kib=max(s["rss_kib"] for s in samples), peak_file_kib=max(s["file_kib"] for s in samples),
         min_available_kib=min(s["available_kib"] for s in samples),
         memory_file_bytes=mem.st_size, memory_file_allocated_bytes=mem.st_blocks * 512,
         last_sample_before_process_exit=True, **syscalls)
    return mem


def cell(out, revision, data_dir, jail_base, mib, round_no, mode):
    machine_id = json.loads(machine("run", "--image", IMAGE, "--name", "profile", "--namespace",
                                   "resuspend-ci", "--memory", str(mib), "--vcpus", "2",
                                   "--volume", "1G:/data", "--sleep", "never", "--",
                                   "sleep", "86400"))["id"]
    jail = jail_base / "firecracker" / machine_id.replace("_", "-") / "root"
    try:
        machine("wait", "--for", "running", machine_id)
        guest(machine_id, "echo first > /dev/shm/mark; dd if=/dev/urandom of=/data/mark "
              "bs=1M count=8 2>/dev/null; sha256sum /data/mark > /data/sum; sync")
        old = sample_stop(out, revision, machine_id, data_dir, jail, mib, round_no, "cold", None)
        with (jail / "snap.mem").open("rb", buffering=0) as source:
            # The open file survives the daemon unlinking the path at wake. Drop all Linux page
            # caches at the same point in every cell. This does not promise a cold ZFS ARC.
            os.sync()
            Path("/proc/sys/vm/drop_caches").write_text("3\n")
            start = time.monotonic()
            machine("start", machine_id)
            machine("wait", "--for", "running", machine_id)
            wake_ms = ms(start)
            if (jail / "snap.mem").exists():
                raise RuntimeError("wake did not consume the old suspend files")
            if mode == "read_after_wake":
                future = []
                def background():
                    try:
                        prefetch(source.fileno(), mode, out, mib, round_no)
                    except Exception as exc:
                        future.append(exc)
                worker = threading.Thread(target=background, daemon=True)
                worker.start()
            try:
                if guest(machine_id, "cat /dev/shm/mark; sha256sum -cs /data/sum") != "first":
                    raise RuntimeError("first wake lost memory or disk")
                guest(machine_id, "echo second >> /dev/shm/mark")
            finally:
                if mode == "read_after_wake":
                    worker.join(timeout=180)
                    if worker.is_alive():
                        raise RuntimeError("background read timed out")
                    if future:
                        raise future[0]
            if mode in ("read_before_stop", "populate_before_stop"):
                prefetch(source.fileno(), mode, out, mib, round_no)
            new = sample_stop(out, revision, machine_id, data_dir, jail, mib, round_no, mode, wake_ms)
            if new.st_ino == old.st_ino:
                raise RuntimeError("second snapshot did not use a new inode")
        start = time.monotonic()
        machine("start", machine_id)
        machine("wait", "--for", "running", machine_id)
        second_wake_ms = ms(start)
        if guest(machine_id, "cat /dev/shm/mark; sha256sum -cs /data/sum") != "first\nsecond":
            raise RuntimeError("second wake lost memory or disk")
        emit(out, kind="verification", mib=mib, round=round_no, mode=mode, wake_ms=second_wake_ms)
    finally:
        machine("rm", machine_id)


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


def sample_cell(out, revision, data_dir, jail_base, mib, round_no, mode):
    emit(out, kind="cell", mib=mib, round=round_no, mode=mode)
    cell(out, revision, data_dir, jail_base, mib, round_no, mode)


def failure(out, error):
    call = None
    if isinstance(error, subprocess.CalledProcessError):
        call = {"command": list(error.cmd[:3]), "exit": error.returncode}
    locations = [
        {"function": s.name, "line": s.lineno}
        for s in traceback.extract_tb(error.__traceback__) if Path(s.filename).name == "resuspend.py"
    ]
    emit(out, kind="failure", type=type(error).__name__, locations=locations, call=call,
         missing_key=str(error) if isinstance(error, KeyError) else None,
         fixture_error=str(error) if type(error) is RuntimeError else None)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, required=True, choices=range(1, 9))
    ap.add_argument("--revision", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--sizes", type=int, choices=(2048, 4096, 8192, 16384), nargs="+",
                    default=(2048, 4096, 8192))
    ap.add_argument("--trace-only", action="store_true")
    ap.add_argument("--require-diff", action="store_true",
                    help="measure only untraced cold and tracked-Diff daemon stops")
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device() or not CONFIG.exists() or not PROFILE.exists()):
        ap.error("requires the disposable GitHub-hosted KVM resuspend fixture")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupt)
    cfg = yaml.safe_load(CONFIG.read_bytes())
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token"):
        ap.error("requires the isolated, loopback native CI configuration")
    if args.require_diff and (args.trace_only or cfg.get("resuspend_diff") is not True
                              or cfg.get("balloon", {}).get("enabled") is not False):
        ap.error("requires the tracked Diff setting and a no-balloon fixture without tracing")
    data_dir = Path(cfg.get("data_dir", "/var/lib/briqyard"))
    jail_base = Path(cfg.get("jail_dir") or data_dir / "jail")
    with args.out.open("x") as out:
        fc = cfg["firecracker"]
        with Path(fc).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        with Path("/usr/local/bin/briqyardd").open("rb") as binary:
            daemon_digest = hashlib.file_digest(binary, "sha256").hexdigest()
        emit(out, kind="host", revision=args.revision, firecracker=run(fc, "--version").splitlines()[0],
             resuspend_diff=cfg.get("resuspend_diff") is True,
             firecracker_sha256=digest, daemon_sha256=daemon_digest,
             kernel=os.uname().release, cpus=os.cpu_count(),
             mem_total=Path("/proc/meminfo").read_text().splitlines()[0],
             storage=run("findmnt", "-n", "-o", "FSTYPE", "--target", str(jail_base)).strip(),
             arc_max_bytes=Path("/sys/module/zfs/parameters/zfs_arc_max").read_text().strip())
        try:
            run("briqyard", "status")
            measured = []
            for mib in args.sizes:
                if mib + 256 > cfg["capacity"]["memory_mb"]:
                    emit(out, kind="skipped", mib=mib, reason="outside native fixture admission")
                    continue
                measured.append(mib)
                if not args.trace_only:
                    for round_no in range(1, args.rounds + 1):
                        modes = (["tracked_diff"] if args.require_diff else
                                 MODES[round_no % len(MODES):] + MODES[:round_no % len(MODES)])
                        for mode in modes:
                            sample_cell(out, args.revision, data_dir, jail_base, mib, round_no, mode)
            if args.require_diff:
                if tuple(measured) != tuple(args.sizes):
                    raise RuntimeError("required candidate sizes did not fit fixture admission")
            else:
                for mib in measured:
                    sample_cell(out, args.revision, data_dir, jail_base, mib, 0, "baseline")
            emit(out, kind="complete")
        except Exception as error:
            failure(out, error)
            raise SystemExit("suspend fixture failed; see failure receipt") from None


if __name__ == "__main__":
    main()
