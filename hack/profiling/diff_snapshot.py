#!/usr/bin/env python3
"""Compare Firecracker's Diff modes on the disposable native runner, not a live daemon."""

import argparse
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import time
import tty

import yaml

from resuspend import emit, ms, run


PAGE = 4096
MIB = 1024**2
FICLONE = 0x40049409
MADV_PAGEOUT = 21
SYS_PROCESS_MADVISE_X86_64 = 440


class IoVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=150)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class Firecracker:
    def __init__(self, binary, bus_path, group=None):
        self.binary = binary
        self.bus_path = bus_path
        self.group = group
        self.proc = None
        self.tty = None
        self.pending = bytearray()

    def __enter__(self):
        try:
            self.tty, slave = pty.openpty()
            try:
                tty.setraw(slave)
                self.proc = subprocess.Popen(
                    (self.binary, "--api-sock", str(self.bus_path), "--level", "Error"),
                    stdin=slave, stdout=slave, stderr=subprocess.DEVNULL,
                )
                if self.group is not None:
                    (self.group / "cgroup.procs").write_text(str(self.proc.pid))
            finally:
                os.close(slave)
            for _ in range(240):
                if self.bus_path.is_socket():
                    try:
                        self.request("GET", "/")
                        return self
                    except ConnectionRefusedError:
                        pass
                if self.proc.poll() is not None:
                    raise RuntimeError("Firecracker quit before its API appeared")
                time.sleep(0.025)
            raise RuntimeError("Firecracker did not start its API")
        except BaseException:
            self.close()
            raise

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        if self.tty is not None:
            os.close(self.tty)
            self.tty = None
        self.bus_path.unlink(missing_ok=True)

    def request(self, method, route, data=None):
        conn = UnixHTTP(self.bus_path)
        try:
            conn.request(method, route, json.dumps(data) if data is not None else None,
                         {"Content-Type": "application/json"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status not in (200, 204):
                detail = json.loads(body).get("fault_message", "") if body.startswith(b"{") else ""
                raise RuntimeError(f"Firecracker {route} returned {resp.status}: {detail[:250]}")
        finally:
            conn.close()

    def boot(self, kernel, drives, mib):
        self.request("PUT", "/machine-config", {"vcpu_count": 2, "mem_size_mib": mib})
        self.request("PUT", "/boot-source", {
            "kernel_image_path": kernel,
            "boot_args": "console=ttyS0 quiet panic=1 reboot=k root=/dev/vda rw rootfstype=ext4 "
                         "devtmpfs.mount=1 init=/oracle",
        })
        for i, drive in enumerate(drives):
            name = "root" if i == 0 else "data"
            self.request("PUT", f"/drives/{name}", {
                "drive_id": name, "path_on_host": str(drive), "is_root_device": i == 0,
                "is_read_only": False, "cache_type": "Writeback",
            })
        self.request("PUT", "/actions", {"action_type": "InstanceStart"})
        self.oracle("READY")

    def oracle(self, response, cmd=None):
        if cmd is not None:
            self.pending.clear()
            os.write(self.tty, f"{cmd}\n".encode())
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            line, sep, rest = self.pending.partition(b"\n")
            if sep:
                self.pending = rest
                line = line.rstrip(b"\r")
                if line == b"ORACLE ERROR":
                    raise RuntimeError("guest memory or disk oracle failed")
                match = re.fullmatch(fr"ORACLE {response}(?: (\d+))?".encode(), line)
                if match:
                    return int(match[1]) if match[1] else None
                continue
            if len(self.pending) > 65536:
                self.pending.clear()
            if select.select([self.tty], [], [], max(0, deadline - time.monotonic()))[0]:
                self.pending.extend(os.read(self.tty, 65536))
        raise RuntimeError(f"guest did not answer {response}")

    def pause(self):
        self.request("PATCH", "/vm", {"state": "Paused"})

    def save(self, state, memory, mode):
        self.request("PUT", "/snapshot/create", {
            "snapshot_type": mode, "snapshot_path": str(state), "mem_file_path": str(memory),
            "sync_snapshot_files": True,
        })

    def load(self, state, memory, track):
        self.request("PUT", "/snapshot/load", {
            "snapshot_path": str(state),
            "mem_backend": {"backend_type": "File", "backend_path": str(memory)},
            "resume_vm": True, "track_dirty_pages": track,
        })


def make_drives(root, oracle):
    fs = root / "root-tree"
    fs.mkdir()
    for name in ("dev", "proc", "data"):
        (fs / name).mkdir()
    os.mknod(fs / "dev/console", 0o600 | 0o20000, os.makedev(5, 1))
    shutil.copy2(oracle, fs / "oracle")
    drives = root / "root.ext4", root / "data.ext4"
    for drive in drives:
        with drive.open("xb") as f:
            f.truncate(64 * MIB)
        opts = ("-d", str(fs)) if drive == drives[0] else ()
        run("mkfs.ext4", "-Fq", *opts, str(drive))
    return drives


def clone_or_copy(base, scratch):
    with base.open("rb", buffering=0) as src, scratch.open("xb", buffering=0) as dst:
        try:
            fcntl.ioctl(dst.fileno(), FICLONE, src.fileno())
        except OSError as e:
            if e.errno not in (errno.EOPNOTSUPP, errno.EXDEV, errno.EINVAL, errno.ENOTTY):
                raise
            shutil.copyfileobj(src, dst, 4 * MIB)
            os.fsync(dst.fileno())
            return "copy", e.errno
        return "reflink", None


def host_page(pid, base, marker_offset):
    for line in (Path("/proc") / str(pid) / "maps").read_text().splitlines():
        fields = line.split(None, 5)
        if len(fields) != 6 or fields[5] != str(base):
            continue
        start, end = (int(v, 16) for v in fields[0].split("-"))
        off = int(fields[2], 16)
        if off <= marker_offset < off + end - start:
            return start + marker_offset - off
    raise RuntimeError("the guest marker is not in the original File mapping")


def pagemap(pid, address):
    with (Path("/proc") / str(pid) / "pagemap").open("rb", buffering=0) as f:
        return struct.unpack("=Q", os.pread(f.fileno(), 8, address // PAGE * 8))[0]


def page_out(pid, address):
    if not pagemap(pid, address) & (1 << 63):
        raise RuntimeError("the dirty oracle page was not resident before page-out")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    iov = IoVec(address, PAGE)
    fd = os.pidfd_open(pid)
    try:
        for _ in range(20):
            rc = libc.syscall(SYS_PROCESS_MADVISE_X86_64, fd, ctypes.byref(iov),
                              ctypes.c_size_t(1), MADV_PAGEOUT, 0)
            if rc != PAGE:
                return False, ctypes.get_errno() if rc == -1 else None
            if pagemap(pid, address) & (1 << 62):
                return True, None
            time.sleep(0.05)
    finally:
        os.close(fd)
    return False, None


def swap_cached(group):
    values = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
    return int(values["swapcached"])


def reclaim_swap_cache(group):
    for _ in range(8):
        if swap_cached(group) == 0:
            return
        try:
            (group / "memory.reclaim").write_text("4M swappiness=max")
        except OSError as e:
            if e.errno != errno.EAGAIN:
                raise
        time.sleep(0.05)


@contextlib.contextmanager
def memory_group():
    root = Path("/sys/fs/cgroup")
    if "memory" not in (root / "cgroup.subtree_control").read_text().split():
        raise RuntimeError("the disposable runner did not enable the memory controller")
    group = root / f"briqyard-diff-oracle-{os.getpid()}"
    group.mkdir()
    try:
        yield group
    finally:
        group.rmdir()


@contextlib.contextmanager
def swap_fixture():
    if len(Path("/proc/swaps").read_text().splitlines()) > 1:
        yield True
        return
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp:
        path = Path(tmp) / "swap"
        run("fallocate", "-l", "512M", str(path))
        path.chmod(0o600)
        run("mkswap", "-f", str(path))
        try:
            run("swapon", str(path))
        except subprocess.CalledProcessError:
            yield False
            return
        try:
            yield True
        finally:
            run("swapoff", str(path))


def locate_marker(base, gpa):
    # x86 offsets are packed across the MMIO hole. Find the region without hardcoding
    # the kernel's selected GPA: the synthetic 64-byte fixture value occurs exactly once.
    marker = bytes((73 + i * 131) % 251 for i in range(64))
    with base.open("rb", buffering=0) as f:
        if os.pread(f.fileno(), len(marker), gpa) == marker:
            return gpa
        offset = 0
        found = None
        while block := f.read(4 * MIB):
            for i in range(0, len(block), PAGE):
                if block[i:i + len(marker)] == marker:
                    if found is not None:
                        raise RuntimeError("the fixture marker is ambiguous")
                    found = offset + i
            offset += len(block)
        if found is None:
            raise RuntimeError("the fixture marker was not saved")
        return found


def stats(pid):
    status = dict(line.split(":", 1) for line in
                  (Path("/proc") / str(pid) / "status").read_text().splitlines())
    return {k: int(status[k].split()[0]) for k in ("VmRSS", "RssAnon", "RssFile", "VmSwap")}


def read_value(path, offset):
    with path.open("rb", buffering=0) as mem:
        return os.pread(mem.fileno(), 64, offset)


def check_wake(fc, bus, state, memory):
    with Firecracker(fc, bus) as vm:
        start = time.monotonic()
        vm.load(state, memory, track=False)
        load = ms(start)
        bad_bytes = vm.oracle("GET", "get 177")
        return load, ms(start), bad_bytes


def cell(out, root, bus, fc, kernel, oracle, mib, round_no, tracked, eviction_group=None):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        tmp = Path(tmp)
        bus = bus / "fc.sock"
        drives = make_drives(tmp, oracle)
        base_state, base = tmp / "base.state", tmp / "base.mem"
        merged_state, merged = tmp / "merged.state", tmp / "merged.mem"
        full_state, full = tmp / "full.state", tmp / "full.mem"
        with Firecracker(fc, bus) as vm:
            vm.boot(kernel, drives, mib)
            gpa = vm.oracle("SET", "set 73")
            vm.pause()
            vm.save(base_state, base, "Full")
        if base.stat().st_size != mib * MIB:
            raise RuntimeError("the Full base is not the configured size")
        offset = locate_marker(base, gpa)
        original = read_value(base, offset)
        os.sync()
        Path("/proc/sys/vm/drop_caches").write_text("3\n")
        with Firecracker(fc, bus, group=eviction_group) as vm:
            start = time.monotonic()
            vm.load(base_state, base, track=tracked)
            wake = ms(start)
            try:
                bad_base_bytes = vm.oracle("GET", "get 73")
            except RuntimeError as error:
                raise RuntimeError(f"base wake: {error}") from error
            if bad_base_bytes != 0:
                raise RuntimeError("base restore changed the guest memory")
            start = time.monotonic()
            if vm.oracle("SET", "set 177") != gpa:
                raise RuntimeError("guest marker did not remain at the same GPA")
            dirty = ms(start)
            # Avoid faulting it in again until after Diff. Pause first to keep the workload fixed.
            start = time.monotonic()
            vm.pause()
            pause = ms(start)
            swapped, swap_error = False, None
            if eviction_group is not None:
                address = host_page(vm.proc.pid, base, offset)
                swapped, swap_error = page_out(vm.proc.pid, address)
                if swapped:
                    reclaim_swap_cache(eviction_group)
            start = time.monotonic()
            method, clone_error = clone_or_copy(base, merged)
            clone = ms(start)
            resident = stats(vm.proc.pid)
            uncached = None
            if eviction_group is not None:
                cache = swap_cached(eviction_group)
                uncached = cache == 0
                page_status = pagemap(vm.proc.pid, address)
                swapped = (swapped and resident["VmSwap"] >= PAGE // 1024
                           and page_status >> 62 == 1)
                emit(out, kind="before_eviction_diff", tracked=tracked, swapped=swapped,
                     swap_cache_bytes=cache, swap_error=swap_error, method=method,
                     vmm_swap_kib=resident["VmSwap"])
            start = time.monotonic()
            vm.save(merged_state, merged, "Diff")
            diff = ms(start)
            expected = bytes((177 + i * 131) % 251 for i in range(64))
            marker_in_diff = read_value(merged, offset) == expected
            start = time.monotonic()
            vm.save(full_state, full, "Full")
            reference_full = ms(start)
        comparison = subprocess.run(("cmp", "-s", str(merged), str(full)), timeout=180).returncode
        if comparison not in (0, 1):
            raise RuntimeError("the byte comparison did not complete")
        if original != read_value(base, offset) or read_value(full, offset) != expected:
            raise RuntimeError("scratch write changed the base or the Full oracle is wrong")
        if eviction_group is not None:
            emit(out, kind="eviction_comparison", tracked=tracked, swapped=swapped,
                 swap_cache_empty=uncached, method=method, byte_equal=comparison == 0,
                 changed_marker_in_diff=marker_in_diff)
            _, full_usable, full_bad_bytes = check_wake(fc, bus, full_state, full)
            emit(out, kind="eviction_full_wake", tracked=tracked,
                 usable_ms=full_usable, guest_mismatches=full_bad_bytes)
            if full_bad_bytes != 0:
                raise RuntimeError("eviction Full oracle did not preserve memory and disk")
        try:
            load, usable, bad_bytes = check_wake(fc, bus, merged_state, merged)
        except (RuntimeError, OSError) as error:
            if eviction_group is None:
                raise RuntimeError(f"merged wake: {error}") from error
            load = usable = bad_bytes = None
            emit(out, kind="eviction_merged_wake_error", tracked=tracked, error=str(error)[:250])
        emit(out, kind="sample", mib=mib, round=round_no, tracked=tracked,
             eviction_test=eviction_group is not None, swap_cache_empty=uncached,
             swapped=swapped, swap_error=swap_error, method=method, clone_error=clone_error,
             timings_with_reflink=method == "reflink", observed_uncached_eviction=swapped and uncached,
             base_wake_ms=wake, guest_write_and_sync_ms=dirty, pause_ms=pause, base_copy_ms=clone,
             diff_ms=diff, through_durable_diff_ms=pause + clone + diff,
             reference_full_ms=reference_full, merged_load_ms=load, merged_usable_ms=usable,
             mem_before_diff_kib=resident, base_allocated_bytes=base.stat().st_blocks * 512,
             merged_allocated_bytes=merged.stat().st_blocks * 512, byte_equal=comparison == 0,
             changed_marker_in_diff=marker_in_diff, guest_mismatches=bad_bytes)
        if tracked and (comparison != 0 or bad_bytes != 0):
            raise RuntimeError("tracked Diff changed memory relative to Full")
        if comparison == 0 and bad_bytes != 0:
            raise RuntimeError("equivalent memory file did not produce a usable Diff wake")
        return swapped and uncached


def interrupted(sig, _frame):
    raise SystemExit(128 + sig)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rounds", type=int, choices=range(1, 9), required=True)
    ap.add_argument("--eviction-only", action="store_true")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--oracle", type=Path, required=True)
    args = ap.parse_args()
    if (os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device() or os.uname().machine != "x86_64"
            or os.sysconf("SC_PAGE_SIZE") != PAGE):
        ap.error("requires the disposable GitHub-hosted x86_64 KVM fixture")
    cfg = yaml.safe_load(Path("/etc/briqyard/config.yaml").read_bytes())
    if cfg.get("listen") != "127.0.0.1:7420" or cfg.get("token"):
        ap.error("requires the native CI loopback fixture")
    root = Path(cfg.get("jail_dir") or Path(cfg.get("data_dir", "/var/lib/briqyard")) / "jail")
    if run("findmnt", "-n", "-o", "FSTYPE", "--target", str(root)).strip() != "zfs":
        ap.error("the experiment must run on ZFS")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    with args.out.open("x") as out, tempfile.TemporaryDirectory(prefix="by-diff-", dir="/tmp") as bus:
        fc = cfg["firecracker"]
        with Path(fc).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        emit(out, kind="host", firecracker=run(fc, "--version").splitlines()[0], binary_sha256=digest,
             kernel=os.uname().release, available_cpus=os.cpu_count())
        try:
            if not args.eviction_only:
                for mib in (2048, 4096, 8192):
                    for round_no in range(1, args.rounds + 1):
                        for tracked in (round_no % 2 == 0, round_no % 2 != 0):
                            emit(out, kind="cell", mib=mib, tracked=tracked, round=round_no)
                            cell(out, root, Path(bus), fc, cfg["kernel"], args.oracle, mib, round_no,
                                 tracked)
            with swap_fixture() as available:
                emit(out, kind="swap_available", available=available)
                if available:
                    observed = True
                    failed = False
                    for tracked in (True, False):
                        emit(out, kind="cell", mib=2048, tracked=tracked, round=0, eviction_test=True)
                        try:
                            with memory_group() as group:
                                observed &= cell(out, root, Path(bus), fc, cfg["kernel"], args.oracle,
                                                 2048, 0, tracked, eviction_group=group)
                        except Exception as error:
                            emit(out, kind="eviction_failure", tracked=tracked, error=str(error)[:390])
                            failed = True
                    if failed:
                        raise RuntimeError("a dirty-page eviction cell failed")
                    if not observed:
                        raise RuntimeError("did not observe a swapped marker with empty swap cache in both modes")
                else:
                    raise RuntimeError("could not create the disposable swap control")
        except Exception as error:
            emit(out, kind="failure", error=str(error)[:390])
            raise SystemExit("Diff fixture failed; see bounded receipt") from None
        emit(out, kind="complete")


if __name__ == "__main__":
    main()
