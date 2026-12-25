#!/usr/bin/env python3
"""Qualify three tracked generations on a disposable x86_64 KVM/ZFS host."""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import shutil
import signal
import tempfile

import yaml

from diff_snapshot import FICLONE, Firecracker, MIB, PAGE, interrupted, make_drives
from resuspend import emit, run


WRITES = ((0, 2, 4), (1, 3, 5), (2, 6))
PAGES = 8


def expected_page(page, gen):
    return bytes((gen * 53 + page * 17 + i * 131) % 251 for i in range(PAGE))


def read_page(memory, gpa):
    with memory.open("rb", buffering=0) as f:
        return os.pread(f.fileno(), PAGE, gpa)


def check_image(memory, gpas, generations):
    if memory.stat().st_size != 256 * MIB:
        raise RuntimeError("snapshot memory is not the configured size")
    for page, (gpa, gen) in enumerate(zip(gpas, generations, strict=True)):
        if read_page(memory, gpa) != expected_page(page, gen):
            raise RuntimeError(f"snapshot lost memory page {page} generation {gen}")


def check_guest(vm, generations, disk, stale=None):
    for page, gen in enumerate(generations):
        lost = vm.oracle("GET", f"get {page} {gen}")
        if lost != (PAGE if page == stale else 0):
            raise RuntimeError(f"restored page {page} generation {gen}: {lost} mismatched bytes")
    vm.oracle("DISK", f"disk {disk}")


def reflink(src, dst):
    with src.open("rb", buffering=0) as base, dst.open("xb", buffering=0) as target:
        fcntl.ioctl(target.fileno(), FICLONE, base.fileno())


def chain(out, root, bus, fc, kernel, oracle):
    drives = make_drives(root, oracle)
    base_state, base = root / "base.state", root / "base.mem"
    gpas = []
    generations = [0] * PAGES
    with Firecracker(fc, bus) as vm:
        vm.boot(kernel, drives, 256)
        for page in range(PAGES):
            gpas.append(vm.oracle("SET", f"set {page} 0"))
        vm.oracle("STORED", "store 0")
        vm.pause()
        vm.save(base_state, base, "Full")
    if len(set(gpas)) != PAGES or any(
        addr % PAGE or not PAGE <= addr < 256 * MIB for addr in gpas
    ):
        raise RuntimeError("guest marker GPAs are not distinct low-memory pages")
    check_image(base, gpas, generations)

    for gen, pages in enumerate(WRITES, 1):
        merged_state, merged = root / f"g{gen}.state", root / f"g{gen}.mem"
        full_state, full = root / "reference.state", root / "reference.mem"
        parent_generations = generations[:]
        with Firecracker(fc, bus) as vm:
            vm.load(base_state, base, track=True)
            check_guest(vm, generations, gen - 1)
            for page in pages:
                if vm.oracle("SET", f"set {page} {gen}") != gpas[page]:
                    raise RuntimeError(f"guest marker page {page} moved")
                generations[page] = gen
            vm.oracle("STORED", f"store {gen}")
            vm.pause()
            reflink(base, merged)
            vm.save(merged_state, merged, "Diff")
            vm.save(full_state, full, "Full")
        check_image(base, gpas, parent_generations)
        check_image(merged, gpas, generations)
        check_image(full, gpas, generations)
        drive_copies = tuple(path.with_suffix(".frozen") for path in drives)
        for drive, copy in zip(drives, drive_copies, strict=True):
            shutil.copyfile(drive, copy)
        try:
            with Firecracker(fc, bus) as vm:
                vm.load(full_state, full, track=False)
                check_guest(vm, generations, gen)
        finally:
            for drive, copy in zip(drives, drive_copies, strict=True):
                shutil.copyfile(copy, drive)
        if gen == len(WRITES):
            stale = pages[0]
            negative = root / "stale.mem"
            reflink(merged, negative)
            with negative.open("r+b", buffering=0) as mem:
                if os.pwrite(mem.fileno(), read_page(base, gpas[stale]), gpas[stale]) != PAGE:
                    raise RuntimeError("short stale-page write")
                os.fsync(mem.fileno())
            try:
                with Firecracker(fc, bus) as vm:
                    vm.load(merged_state, negative, track=False)
                    check_guest(vm, generations, gen, stale=stale)
            finally:
                for drive, copy in zip(drives, drive_copies, strict=True):
                    shutil.copyfile(copy, drive)
            check_image(merged, gpas, generations)
            with Firecracker(fc, bus) as vm:
                vm.load(merged_state, merged, track=False)
                check_guest(vm, generations, gen)
            emit(out, kind="negative_control", generation=gen, stale_page=stale, lost_bytes=PAGE)
        for path in (*drive_copies, full_state, full, base, base_state):
            path.unlink()
        base_state, base = merged_state, merged
        emit(out, kind="generation", generation=gen, markers=generations, verified_disk=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, default=Path("/etc/briqyard/config.yaml"))
    ap.add_argument("--oracle", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    if (os.environ.get("BRIQYARD_DISPOSABLE_DIFF_CHAIN") != "1" or os.geteuid() != 0
            or not Path("/dev/kvm").is_char_device() or platform.machine() != "x86_64"
            or os.sysconf("SC_PAGE_SIZE") != PAGE):
        ap.error("requires an explicitly disposable x86_64 KVM test host")
    cfg = yaml.safe_load(args.config.read_bytes())
    if cfg.get("listen") != "127.0.0.1:7420":
        ap.error("requires the loopback-only native fixture")
    work = Path(cfg.get("jail_dir") or Path(cfg["data_dir"]) / "jail").resolve(strict=True)
    if run("findmnt", "-n", "-o", "FSTYPE", "--target", str(work)).strip() != "zfs":
        ap.error("requires an isolated ZFS work directory")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    fc = Path(cfg["firecracker"]).resolve(strict=True)
    kernel = Path(cfg["kernel"]).resolve(strict=True)
    oracle = args.oracle.resolve(strict=True)
    with args.out.open("x") as out, tempfile.TemporaryDirectory(dir=work) as tmp, \
            tempfile.TemporaryDirectory(prefix="by-chain-", dir="/tmp") as sock:
        with fc.open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        emit(out, kind="host", firecracker=run(str(fc), "--version").splitlines()[0],
             binary_sha256=digest, kernel=platform.release())
        try:
            chain(out, Path(tmp), Path(sock) / "fc.sock", str(fc), str(kernel), oracle)
        except Exception as error:
            emit(out, kind="failure", error=str(error)[:390])
            raise SystemExit("Diff chain failed; see receipt") from None
        emit(out, kind="complete")


if __name__ == "__main__":
    main()
