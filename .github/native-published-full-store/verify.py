import hashlib
import json
import re
import stat
import sys
from pathlib import Path


BINARIES = ("briqyard", "briqyard-fleet", "briqyardd", "briqyard-init")
PIN = {
    "SHA256SUMS-x86_64": "d5532b6b5203ba9c9fbc74e9b0db69df04700e2b3e6d06c1de7b8a1c1b1e4d5e",
    "briqyard-linux-x86_64": "99269c9eb1bfe44a39d62fa08590393ed50d2170217ad87fc6865ea3b5c502be",
    "briqyard-fleet-linux-x86_64": "6c4a1058c7ea0a0ec99e73438c3ed7f2310d52bed4cad1cc8df8ed8b9082e823",
    "briqyardd-linux-x86_64": "9d7befd8af4075f920fa8519c3324822614f7efaab4bb75a5572bca4cf4d3da6",
    "briqyard-init-linux-x86_64": "4a40cc80ec1fc21b01859a208620826abef77590f6bb1eb70a08b47b6f9a19e3",
    "firecracker-checked-linux-x86_64.tar.gz": "f460152a1b8dccdc8a5292f5ae6b99a9959292e7100eea8897b0ce2a66d4e6c7",
}
SOURCE = "197e096551b61cbd047526d271df325fb9496e66"
TAG_OBJECT = "36321426cdd746178626c051137e1edee925bd69"
FIXTURE_SHA = "5fa8785f9ed2af9c60e157fb0780eebcdd5a964110a66031163dff2899dc9d6e"
BOOTSTRAP_SHA = "794c6f1731d997a797aa51a2cab9cc1ea1a972fe98f09b85a293330f3d69ab0d"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify_assets(directory, pins=PIN):
    for name, expected in pins.items():
        path = directory / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 134217728, name)
        require(digest(path) == expected, f"{name}: SHA-256 mismatch")
        if name in {f"{binary}-linux-x86_64" for binary in BINARIES}:
            with path.open("rb") as f:
                elf = f.read(64)
            require(
                len(elf) == 64 and elf[:7] == b"\x7fELF\x02\x01\x01"
                and int.from_bytes(elf[16:18], "little") in (2, 3)
                and int.from_bytes(elf[18:20], "little") == 62,
                f"{name}: not an x86_64 executable",
            )
    sums = {}
    for line in (directory / "SHA256SUMS-x86_64").read_text().splitlines():
        sha, name = line.split()
        require(re.fullmatch("[a-f0-9]{64}", sha) and name not in sums, "invalid SHA256SUMS")
        sums[name] = sha
    require(all(sums.get(k) == v for k, v in pins.items() if k != "SHA256SUMS-x86_64"), "release sums mismatch")


def receipt_snapshot(path):
    files = {}
    for entry in path.iterdir():
        require(len(files) < 4096 and re.fullmatch(r"[A-Za-z0-9_-]{1,128}\.json", entry.name), "receipt names/count")
        require(stat.S_ISREG(entry.lstat().st_mode) and 0 < entry.stat().st_size <= 65536, "receipt format")
        raw = entry.read_bytes()
        record = json.loads(raw)
        require(
            record["admission"] == entry.stem and len(record["targets"]) >= 1
            and type(record["expires_at_ms"]) is int and record["expires_at_ms"] > 0,
            "receipt contents",
        )
        files[entry.stem] = hashlib.sha256(raw).hexdigest()
    return files


def confirm_full(before):
    expected = {"idle-2", *(f"legacy-{index}" for index in range(1, 4096))}
    require(before.keys() == expected, "legacy store not full before grant")


def confirm_retirement(before, after):
    confirm_full(before)
    require(0 < len(after) < 4096 and "idle-1" in after and "legacy-1" not in after, "no demonstrated retirement")
    for retained in ("legacy-4094", "legacy-4095"):
        require(retained in before and before[retained] == after.get(retained), "retained protection changed")
    return {"initial_count": len(before), "remaining_count": len(after), "retained_deadline_and_envelope": True}


if __name__ == "__main__":
    try:
        command, *args = sys.argv[1:]
        if command == "assets":
            verify_assets(Path(args[0]))
        elif command == "snapshot":
            print(json.dumps(receipt_snapshot(Path(args[0]))))
        elif command == "full":
            confirm_full(json.loads(Path(args[0]).read_bytes()))
        elif command == "retirement":
            print(json.dumps(confirm_retirement(*(json.loads(Path(p).read_bytes()) for p in args))))
        else:
            raise ValueError("unknown verification command")
    except (OSError, ValueError, KeyError) as error:
        print(f"qualification verification failed: {error}", file=sys.stderr)
        sys.exit(1)
