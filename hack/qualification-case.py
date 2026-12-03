"""First qualification failure. The publisher emits only constants from this table."""
import json
import os
from pathlib import Path
import stat
import sys


CASES = """
security_checks unknown
create_interrupted create_settled create_state create_again
fork_interrupted fork_source fork_state fork_counter fork_again
backup_interrupted backup_source backup_listed backup_catalog backup_unlisted_stream
backup_restore backup_again snapshot_interrupted snapshot_recovered snapshot_again
suspend_interrupted suspend_state suspend_recovered suspend_again
vmm_restart fleet_down fleet_ready fleet_list fleet_create
power_settled power_running power_counters
pool_full pool_create_refused pool_create_state pool_liveness pool_pressure
pool_placement pool_placement_resumed pool_create_resumed
""".split()
STAGES = {"setup": "setup", "active": "unknown", "cleanup": "teardown", "done": "unknown"}
PUBLIC = {(name + "\n").encode(): name for name in CASES}
LIMIT = max(map(len, PUBLIC))


def create(directory, name, value):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        os.write(fd, (value + "\n").encode())
    finally:
        os.close(fd)


def read(directory, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > LIMIT):
            return b""
        return os.read(fd, LIMIT + 1)
    finally:
        os.close(fd)


def operate(args):
    root = Path(os.environ["RUNNER_TEMP"])
    path = Path(os.environ["QUAL_CASE_DIR"])
    if not root.is_absolute() or path.parent != root or path.name == "..":
        return "unknown"
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
            return "unknown"
        if len(args) == 2 and args[0] == "fail":
            create(directory, "first", args[1] if args[1] in CASES else "unknown")
        elif len(args) == 2 and args[0] == "stage" and args[1] in STAGES:
            create(directory, "stage-" + args[1], args[1])
        elif args == ["publish"]:
            first = read(directory, "first")
            if first is not None:
                return PUBLIC.get(first, "unknown")
            for stage, fallback in reversed(STAGES.items()):
                marker = read(directory, "stage-" + stage)
                if marker is not None:
                    return fallback if marker == (stage + "\n").encode() else "unknown"
    finally:
        os.close(directory)
    return "unknown"


if __name__ == "__main__":
    try:
        case = operate(sys.argv[1:])
    except (KeyError, OSError, ValueError):
        case = "unknown"
    if sys.argv[1:] == ["publish"]:
        print(json.dumps({"failure_id": case}, separators=(",", ":")))
