import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


READER = Path(__file__).with_name("native-stopped-move-reader.sh").resolve()
STUB = """#!/usr/bin/env bash
case "${0##*/}" in
  curl)
    case "${@: -1}" in
      http://127.0.0.1:7430/v1/hosts) printf '%s\\n' "$HOSTS" ;;
      http://127.0.0.1:7430/v1/status) printf '%s\\n' "$FLEET" ;;
      http://127.0.0.1:7420/v1/status)
        printf '%s\\n' '{"machines":0,"running":0,"stopped_move_reader_v1":true}' ;;
      *) exit 99 ;;
    esac ;;
  sudo)
    case "$1" in
      systemctl|find) ;;
      zpool) echo byard ;;
      *) exit 99 ;;
    esac ;;
  briqyard)
    if [ "$1 $2" = 'machine run' ]; then
      echo 'create reached' >&2
      exit 17
    fi ;;
  sleep) ;;
esac
"""


class StoppedMoveReaderAdmission(unittest.TestCase):
    def run_fixture(self, capacity, memory, disk):
        with tempfile.TemporaryDirectory() as work:
            bindir = Path(work) / "bin"
            bindir.mkdir()
            stub = bindir / "stub"
            stub.write_text(STUB)
            stub.chmod(0o755)
            for name in ("curl", "sudo", "briqyard", "sleep"):
                (bindir / name).symlink_to(stub)
            return subprocess.run(
                ["bash", str(READER)],
                env={
                    **os.environ,
                    "PATH": f"{bindir}:{os.environ['PATH']}",
                    "RUNNER_ENVIRONMENT": "github-hosted",
                    "RUNNER_TEMP": work,
                    "BRIQYARD_NATIVE_STOPPED_MOVE_READER": "native-ci-two-hosts",
                    "HOSTS": json.dumps([
                        {"id": "local", "state": "ready", "capacity": {"memory_mb": capacity}}
                    ]),
                    "FLEET": json.dumps({
                        "hosts": 1, "ready": 1,
                        "regions": [{"region": "dev", "largest_slot": {
                            "memory_mb": memory, "disk_mb": disk,
                        }}],
                    }),
                },
                capture_output=True,
                text=True,
                timeout=20,
            )

    def test_refuses_ready_placeholder_or_insufficient_placement_room(self):
        for capacity, memory, disk in [
            (0, 0, 0),
            (8192, 0, 0),
            (8192, 383, 3072),
            (8192, 384, 3071),
        ]:
            with self.subTest(capacity=capacity, memory=memory, disk=disk):
                done = self.run_fixture(capacity, memory, disk)
                self.assertNotEqual(done.returncode, 0)
                self.assertNotIn("create reached", done.stderr)
                self.assertIn("fixture phase::admission", done.stdout)

    def test_admitting_host_reaches_actual_create_and_still_fails_on_create_error(self):
        done = self.run_fixture(8192, 384, 3072)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("create reached", done.stderr)
        self.assertIn("fixture phase::workload-setup", done.stdout)
