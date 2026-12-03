import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from verify import BINARIES, FIXTURE_SHA, confirm_retirement, receipt_snapshot, verify_assets


class QualificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def artifacts(self, machine=62):
        elf = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00" + machine.to_bytes(2, "little") + bytes(44)
        pins = {}
        for binary in BINARIES:
            name = f"{binary}-linux-x86_64"
            (self.root / name).write_bytes(elf)
            pins[name] = hashlib.sha256(elf).hexdigest()
        sums = "".join(f"{h}  {name}\n" for name, h in pins.items()).encode()
        (self.root / "SHA256SUMS-x86_64").write_bytes(sums)
        pins["SHA256SUMS-x86_64"] = hashlib.sha256(sums).hexdigest()
        return pins

    def test_wrong_bytes_wrong_arch_and_symlinks_fail(self):
        pins = self.artifacts()
        verify_assets(self.root, pins)
        name = self.root / "briqyardd-linux-x86_64"
        name.write_bytes(name.read_bytes() + b"x")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            verify_assets(self.root, pins)
        with self.assertRaisesRegex(ValueError, "not an x86_64 executable"):
            verify_assets(self.root, self.artifacts(machine=183))
        pins = self.artifacts()
        name.rename(self.root / "alias")
        name.symlink_to("alias")
        with self.assertRaises(ValueError):
            verify_assets(self.root, pins)

    def test_snapshot_rejects_malformed_receipts(self):
        entry = self.root / "old.json"
        entry.write_text(json.dumps({"admission": "old", "targets": [{"machine": "gone"}], "expires_at_ms": 1}))
        self.assertEqual(set(receipt_snapshot(self.root)), {"old"})
        entry.write_text(json.dumps({"admission": "other", "targets": [{}], "expires_at_ms": 1}))
        with self.assertRaisesRegex(ValueError, "receipt contents"):
            receipt_snapshot(self.root)

    def test_requires_retirement_and_preserves_witnesses(self):
        before = {"idle-2": "old", **{f"legacy-{index}": "old" for index in range(1, 4096)}}
        after = {"idle-1": "fresh", "legacy-4094": "old", "legacy-4095": "old"}
        self.assertEqual(confirm_retirement(before, after)["remaining_count"], 3)
        for bad in ({**after, "legacy-4094": "changed"}, {**after, "legacy-1": "still here"}):
            with self.assertRaises(ValueError):
                confirm_retirement(before, bad)
        del before["legacy-2"]
        with self.assertRaisesRegex(ValueError, "not full"):
            confirm_retirement(before, after)

    def test_overlay_keeps_full_store_driver_and_teardown_but_no_built_runtime(self):
        repo = Path(__file__).resolve().parents[2]
        fixture = Path("hack/scoped-execution-native.sh")
        source = repo / ".published-fixture" if (repo / ".published-fixture").is_dir() else repo
        copy = self.root / fixture
        copy.parent.mkdir()
        copy.write_bytes((source / fixture).read_bytes())
        self.assertEqual(hashlib.sha256(copy.read_bytes()).hexdigest(), FIXTURE_SHA)
        overlay = repo / ".github/native-published-full-store/full-store.patch"
        subprocess.run(["git", "apply", str(overlay)], cwd=self.root, check=True)
        subprocess.run(["bash", "-n", str(copy)], check=True)
        text = copy.read_text()
        self.assertIn("for i in range(4096)", text)
        self.assertIn("trap cleanup EXIT", text)
        self.assertLess(text.index('full "$QUAL_WORK/before.json"'), text.index('sudo "$DRIVER" run'))
        self.assertLess(text.index('sudo "$DRIVER" run'), text.index("PHASE=verify_retirement"))
        self.assertNotIn("cargo test", text)
        self.assertNotIn("FLEET_TEST", text)


if __name__ == "__main__":
    unittest.main()
