import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


HACK = Path(__file__).resolve().parent
HELPER = HACK / "native-stopped-move-fallback.sh"
RUNTIME = HACK / "bootstrap" / "runtime.sh"
HANDOVER = "  systemctl kill --kill-whom=main --signal=SIGUSR2 briqyardd\n"
DAEMON = "briqyardd-linux-x86_64"


def run(script, *args):
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script, "fixture", *map(str, args)],
        capture_output=True,
        check=False,
        text=True,
        timeout=20,
    )


class CompatibleFallback(unittest.TestCase):
    def test_address_rows_use_the_on_disk_tenants_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp)
            tenants = store / "tenants"
            endpoints = store / "endpoints"
            tenants.mkdir()
            endpoints.mkdir()
            created = "2026-12-24T00:00:00Z"
            namespace = tenants / "old-addresses.json"
            namespace.write_text(json.dumps({"subnet_index": 12, "created_at": created}))
            host = "old-addresses.byard.localhost"
            for protocol in ("tcp", "http"):
                (endpoints / f"ep_{protocol}.json").write_text(json.dumps({
                    "id": f"ep_{protocol}", "created_at": created, "port": 8080,
                    "host": host if protocol == "http" else "",
                }))
            script = (
                '. "$1"; sudo() { "$@"; }; STORE=$2; COMPAT_NS=old-addresses; '
                'compatible_address_rows ep_tcp ep_http 10.64.12.0/24 30000'
            )
            result = run(script, HELPER, store)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {
                "subnet": {"index": 12, "cidr": "10.64.12.0/24", "created_at": created},
                "endpoints": [
                    {"id": "ep_tcp", "created_at": created, "guest_port": 8080,
                     "delivery": {"tcp": "127.0.0.1:30000"}},
                    {"id": "ep_http", "created_at": created, "guest_port": 8080,
                     "delivery": {"http": host}},
                ],
            })
            namespace.unlink()
            self.assertNotEqual(run(script, HELPER, store).returncode, 0)

    def test_bundle_is_distinct_and_keeps_all_other_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            head = Path(tmp) / "head"
            alt = Path(tmp) / "alt"
            head.mkdir()
            original = b"#!/bin/sh\nprintf 'stopped-move-rollback-v1\\n'\nexit 0\n"
            (head / DAEMON).write_bytes(original)
            unchanged = (
                "briqyard-linux-x86_64",
                "briqyard-fleet-linux-x86_64",
                "briqyard-init-linux-x86_64",
                "firecracker-checked-linux-x86_64.tar.gz",
                "nested-vmlinux-x86_64",
                "nested-modules-x86_64.ext4",
                "nested-versions-x86_64.json",
            )
            for name in unchanged:
                (head / name).write_text(name)
            result = run(
                '. "$1"; COMPAT_CLASSES=nested; compatible_release "$2" "$3"',
                HELPER, head, alt,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((head / DAEMON).read_bytes(), original)
            self.assertNotEqual((alt / DAEMON).read_bytes(), original)
            sums = {name: digest for digest, name in
                    (line.split() for line in (alt / "SHA256SUMS-x86_64").read_text().splitlines())}
            self.assertEqual(set(sums), {DAEMON, *unchanged})
            for name in sums:
                self.assertEqual(sums[name], hashlib.sha256((alt / name).read_bytes()).hexdigest())
            for name in unchanged:
                self.assertEqual((alt / name).read_bytes(), (head / name).read_bytes())

    def test_injected_failure_reaches_real_cleanup_after_candidate_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "bootstrap.sh"
            injected = root / "fixture.sh"
            binary_dir = root / "bin"
            rollback = root / "rollback"
            binary_dir.mkdir()
            rollback.mkdir()
            retained = {name: f"retained {name}" for name in ("briqyard", "briqyard-fleet", "briqyardd")}
            for name, value in retained.items():
                (rollback / name).write_text(value)
                (binary_dir / name).write_text(f"installed {name}")
            config = root / "config.yaml"
            config.write_text("installed config")
            (rollback / "config.yaml").write_text("retained config")
            daemon_sha = hashlib.sha256((binary_dir / "briqyardd").read_bytes()).hexdigest()
            original.write_text(
                '. "$1"\n'
                'runtime_assignment_compatible() { return 0; }\n'
                'systemctl() { exit 99; }\n'
                'activation_pending=1; rollback_ready=1; new=; candidate=\n'
                'binary_dir=$2; rollback=$3; config_path=$4; daemon_sha=$5\n'
                'trap cleanup_runtime_install EXIT\n'
                'if :; then\n' + HANDOVER + 'fi\n'
            )
            result = run('. "$1"; compatible_inject_failure "$2" "$3"', HELPER, original, injected)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(HANDOVER, original.read_text())
            self.assertNotIn(HANDOVER, injected.read_text())
            result = run(
                'bash -euo pipefail "$@"',
                injected, RUNTIME, binary_dir, rollback, config, daemon_sha,
            )
            self.assertEqual(result.returncode, 73, result.stderr)
            self.assertIn("Disposable fixture reached failed activation", result.stdout)
            self.assertIn("previous executables and configuration restored", result.stderr)
            self.assertEqual(config.read_text(), "retained config")
            for name, value in retained.items():
                self.assertEqual((binary_dir / name).read_text(), value)

    def test_cannot_inject_at_missing_or_ambiguous_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            original = root / "bootstrap.sh"
            injected = root / "fixture.sh"
            for fragment in ("", HANDOVER * 2):
                with self.subTest(fragment=fragment):
                    original.write_text(fragment)
                    result = run(
                        '. "$1"; compatible_inject_failure "$2" "$3"',
                        HELPER, original, injected,
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(injected.exists())

    def test_real_bootstrap_copy_has_one_guarded_fault(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = HACK / "bootstrap-host.sh"
            before = original.read_bytes()
            copy = Path(tmp) / "bootstrap-copy.sh"
            result = run('. "$1"; compatible_inject_failure "$2" "$3"', HELPER, original, copy)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(original.read_bytes(), before)
            modified = copy.read_text()
            self.assertNotIn(HANDOVER, modified)
            self.assertEqual(modified.count('echo "Disposable fixture reached failed activation"'), 1)
            self.assertEqual(run('bash -n "$1"', copy).returncode, 0)


if __name__ == "__main__":
    unittest.main()
