import os
import socket
import sys
import time
from pathlib import Path


def listener_inode(port):
    address = f"0100007F:{port:04X}"
    inodes = set()
    for line in Path("/proc/net/tcp").read_text(encoding="ascii").splitlines()[1:]:
        fields = line.split()
        if fields[1] == address and fields[3] == "0A":
            inodes.add(fields[9])
    if len(inodes) > 1:
        raise ValueError("fixture port has more than one listener")
    return next(iter(inodes), None)


def pid_one_sockets():
    sockets = set()
    for fd in Path("/proc/1/fd").iterdir():
        try:
            target = os.readlink(fd)
        except FileNotFoundError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            sockets.add(target[8:-1])
    return sockets


def await_store(held_port, stale_port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        held = listener_inode(held_port)
        stale = listener_inode(stale_port)
        sockets = pid_one_sockets()
        if held and stale and held != stale and {held, stale} <= sockets:
            return held, stale
        time.sleep(0.05)
    raise ValueError("both fixture listeners must be held by PID 1 before restart")


def check_restart(held_port, stale_port, held, stale):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        sockets = pid_one_sockets()
        if held in sockets and stale not in sockets and listener_inode(held_port) == held:
            if listener_inode(stale_port) is None:
                break
        time.sleep(0.05)
    else:
        raise ValueError("restart did not keep the exact held socket and drop the stale socket")
    with socket.create_connection(("127.0.0.1", held_port), timeout=1) as conn:
        conn.sendall(b"GET / HTTP/1.0\r\n\r\n")
        try:
            conn.recv(1)
        except TimeoutError:
            return
        raise ValueError("an acceptor consumed traffic on the held listener")


def main():
    if (
        os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
        or os.environ.get("BRIQYARD_NATIVE_STOPPED_MOVE_READER") != "native-ci-upgrade"
    ):
        raise SystemExit("stopped-move listeners require the disposable native upgrade fixture")
    mode, first, second, *args = sys.argv[1:]
    held_port, stale_port = int(first), int(second)
    if not 30000 <= held_port < stale_port <= 32767:
        raise SystemExit("listener ports must be distinct and in the disposable fixture range")
    if mode == "before" and not args:
        print(*await_store(held_port, stale_port))
    elif mode == "after" and len(args) == 2 and all(item.isdecimal() for item in args):
        check_restart(held_port, stale_port, *args)
    else:
        raise SystemExit("unknown stopped-move listener fixture step")


if __name__ == "__main__":
    main()
