"""Write a best-effort private marker. Only the workflow may publish a failure ID."""
import os
from pathlib import Path
import re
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
STAGES = ("setup", "active", "cleanup", "done")


def create(directory, name, value):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=directory)
    try:
        os.write(fd, (value + "\n").encode())
    finally:
        os.close(fd)


def operate(args):
    root = Path(os.environ["RUNNER_TEMP"])
    path = Path(os.environ["QUAL_CASE_DIR"])
    if not root.is_absolute() or path.parent != root or not re.fullmatch(r"qualification-case\.[a-zA-Z0-9]{8}", path.name):
        return
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
            return
        if len(args) == 2 and args[0] == "fail":
            create(directory, "first", args[1] if args[1] in CASES else "unknown")
        elif len(args) == 2 and args[0] == "stage" and args[1] in STAGES:
            create(directory, "stage-" + args[1], args[1])
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        operate(sys.argv[1:])
    except (KeyError, OSError, ValueError):
        pass
