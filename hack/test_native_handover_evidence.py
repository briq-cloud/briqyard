import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "handover_evidence", Path(__file__).with_name("native-handover-evidence.py")
)
evidence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(evidence)


class HandoverEvidenceTests(unittest.TestCase):
    def test_failure_receipt_keeps_bounded_counts_but_no_input_text(self):
        data = (
            b"capacity: test-private-fixture-data\n"
            b'native handover evidence: {"code":"ticket_delta","before":0,"after":2,'
            b'"added":2,"removed":0,"unexpected":"test-private-fixture-data"}\n'
            b'native handover evidence: {"code":"test-private-fixture-data"}\n'
        )
        result = evidence.summarize_diagnostics(data)
        self.assertEqual(result["observations"], [
            {"code": "ticket_delta", "before": 0, "after": 2, "added": 2, "removed": 0},
        ])
        self.assertEqual(result["categories"], ["capacity"])
        self.assertNotIn("test-private-fixture-data", json.dumps(result))
        self.assertTrue(evidence.summarize_diagnostics(b"x" * 65537)["truncated"])

    def test_ticket_comparison_requires_one_new_exact_retained_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "before.json"
            after = Path(directory) / "after.json"
            first = "a" * 32
            second = "b" * 32
            before.write_text(json.dumps({"pending": {first: {"id": first}}}))
            after.write_text(json.dumps({"pending": {
                second: {"id": second}, first: {"id": first}
            }}))
            self.assertEqual(evidence.compare_tickets(before, before, 0, 0)["removed"], [])
            result = evidence.compare_tickets(before, after, 1, 0)
            self.assertEqual(result["after"], [first, second])
            self.assertEqual(result["added"], [second])
            with self.assertRaises(ValueError):
                evidence.compare_tickets(before, after, 2, 0)
            purged = Path(directory) / "purged.json"
            purged.write_text(json.dumps({"pending": {}}))
            self.assertEqual(evidence.compare_tickets(after, purged, 0, 2)["removed"],
                             [first, second])
            snapshot = Path(directory) / "snapshot.json"
            snapshot.write_text(json.dumps([second, first]))
            self.assertEqual(evidence.read_tickets(snapshot), [first, second])

    def test_ticket_state_rejects_noncanonical_or_unbounded_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            path.write_text(json.dumps({"pending": {"not-a-ticket": {"id": "not-a-ticket"}}}))
            with self.assertRaises(ValueError):
                evidence.read_tickets(path)
            path.write_bytes(b" " * (4 * 1024 * 1024 + 1))
            with self.assertRaises(ValueError):
                evidence.read_tickets(path)

    def test_daemon_identity_comparison_rejects_noop_handover(self):
        with tempfile.TemporaryDirectory() as directory:
            before = Path(directory) / "before.json"
            after = Path(directory) / "after.json"
            before.write_text(json.dumps({
                "bootId": "boot", "pid": 10, "startTicks": 100, "startMonotonicNs": 1_000
            }))
            after.write_text(json.dumps({
                "bootId": "boot", "pid": 10, "startTicks": 101, "startMonotonicNs": 2_000
            }))
            self.assertTrue(evidence.compare_daemons(before, after)["replaced"])
            after.write_text(before.read_text())
            with self.assertRaises(ValueError):
                evidence.compare_daemons(before, after)

    def test_probe_guard_rejects_fence_and_receipt_protection(self):
        with tempfile.TemporaryDirectory() as directory:
            fence = Path(directory) / "fence.json"
            receipts = Path(directory) / "receipts"
            receipts.mkdir()
            fence.write_text(json.dumps({"protected_until_ms": {}, "pending": {}}))
            self.assertTrue(evidence.check_unprotected(
                fence, receipts, "m_probe", "ns_probe"
            )["unprotected"])
            fence.write_text(json.dumps({
                "protected_until_ms": {"ns_probe": 1000},
                "pending": {},
            }))
            with self.assertRaises(ValueError):
                evidence.check_unprotected(fence, receipts, "m_probe", "ns_probe")
            fence.write_text(json.dumps({"protected_until_ms": {}, "pending": {}}))
            fence.write_text(json.dumps({
                "protected_until_ms": {},
                "pending": {"a" * 32: {"generations": [["ns_probe", 0]]}},
            }))
            with self.assertRaises(ValueError):
                evidence.check_unprotected(fence, receipts, "m_probe", "ns_probe")
            fence.write_text(json.dumps({"protected_until_ms": {}, "pending": {}}))
            (receipts / "receipt.json").write_text(json.dumps({
                "targets": [{"machine": "m_probe", "namespace": "other"}]
            }))
            with self.assertRaises(ValueError):
                evidence.check_unprotected(fence, receipts, "m_probe", "ns_probe")

    def test_success_wait_selects_a_probe_started_after_the_hop(self):
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.jsonl"
            samples.write_text("\n".join(json.dumps(value) for value in [
                {"host": "local", "startedNs": 100, "endedNs": 110, "ok": True},
                {"host": "local", "startedNs": 200, "endedNs": 210, "ok": False},
                {"host": "local", "startedNs": 300, "endedNs": 310, "ok": True},
            ]) + "\n")
            self.assertEqual(
                evidence.await_success(samples, "local", 250, 0.1)["startedNs"], 300
            )

    def test_hop_measurement_brackets_contiguous_failed_exec_probes(self):
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.jsonl"
            marks = Path(directory) / "marks.jsonl"
            records = [{"host": "local", "startedNs": 0, "endedNs": 10_000_000, "ok": True}]
            for index in range(1, 28):
                started = index * 3_200_000_000
                records.append({"host": "local", "startedNs": started,
                                "endedNs": started + 10_000_000, "ok": False})
            records.append({"host": "local", "startedNs": 90_000_000_000,
                            "endedNs": 90_010_000_000, "ok": True})
            samples.write_text("\n".join(json.dumps(sample) for sample in records) + "\n")
            marks.write_text("\n".join(json.dumps(mark) for mark in [
                {"host": "local", "hop": "first", "event": "start", "monotonicNs": 1_000_000_000},
                {"host": "local", "hop": "first", "event": "end", "monotonicNs": 89_000_000_000},
            ]) + "\n")
            result = evidence.check_hop(samples, marks, "local", "first", 80_000, 120_000,
                                        daemon_start_ns=100_000_000, startup_min_ms=80_000)
            self.assertEqual(result["failedProbeCount"], 27)
            self.assertGreaterEqual(result["execOutageLowerBoundMs"], 80_000)
            self.assertLess(result["execOutageUpperBoundMs"], 120_000)
            self.assertGreaterEqual(result["daemonStartupElapsedMs"], 80_000)
            split = [{**sample, "ok": True} if i == 12 else sample
                     for i, sample in enumerate(records)]
            samples.write_text("\n".join(json.dumps(sample) for sample in split) + "\n")
            with self.assertRaisesRegex(ValueError, "multiple exec refusal intervals"):
                evidence.check_hop(samples, marks, "local", "first", 0, 120_000)
            short_records = records[:1]
            for index in range(25):
                started = 2_000_000_000 + index * 3_200_000_000
                short_records.append({"host": "local", "startedNs": started,
                                      "endedNs": started + 10_000_000, "ok": False})
            short_records.append({"host": "local", "startedNs": 79_300_000_000,
                                  "endedNs": 79_310_000_000, "ok": True})
            samples.write_text("\n".join(json.dumps(sample) for sample in short_records) + "\n")
            short_marks = Path(directory) / "short-marks.jsonl"
            short_marks.write_text("\n".join(json.dumps(mark) for mark in [
                {"host": "local", "hop": "first", "event": "start", "monotonicNs": 1_000_000_000},
                {"host": "local", "hop": "first", "event": "end", "monotonicNs": 79_100_000_000},
            ]) + "\n")
            with self.assertRaises(ValueError):
                evidence.check_hop(samples, short_marks, "local", "first", 80_000, 120_000,
                                   daemon_start_ns=1_200_000_000, startup_min_ms=80_000)
            records.pop(12)
            samples.write_text("\n".join(json.dumps(sample) for sample in records) + "\n")
            with self.assertRaises(ValueError):
                evidence.check_hop(samples, marks, "local", "first", 80_000, 120_000,
                                   daemon_start_ns=100_000_000, startup_min_ms=80_000)

    def test_uninterrupted_short_hop_has_a_sampling_bound_not_a_zero_claim(self):
        with tempfile.TemporaryDirectory() as directory:
            samples = Path(directory) / "samples.jsonl"
            marks = Path(directory) / "marks.jsonl"
            records = [
                {"host": "fc2", "startedNs": t, "endedNs": t + 100_000_000, "ok": True}
                for t in (0, 1_000_000_000, 2_000_000_000, 3_000_000_000)
            ]
            samples.write_text("\n".join(json.dumps(sample) for sample in records) + "\n")
            marks.write_text("\n".join(json.dumps(mark) for mark in [
                {"host": "fc2", "hop": "first", "event": "start", "monotonicNs": 200_000_000},
                {"host": "fc2", "hop": "first", "event": "end", "monotonicNs": 2_700_000_000},
            ]) + "\n")
            result = evidence.check_hop(samples, marks, "fc2", "first", 0, 6000)
            self.assertEqual(result["failedProbeCount"], 0)
            self.assertEqual(result["execOutageUpperBoundMs"], 1100)
            with self.assertRaisesRegex(ValueError, "no failed exec probe"):
                evidence.check_hop(samples, marks, "fc2", "first", 80_000, 120_000)
            with self.assertRaisesRegex(ValueError, "timing_out_of_bounds"):
                evidence.check_hop(samples, marks, "fc2", "first", 0, 1000)
            records[-1]["startedNs"] += 5_000_000_000
            records[-1]["endedNs"] += 5_000_000_000
            samples.write_text("\n".join(json.dumps(sample) for sample in records) + "\n")
            with self.assertRaisesRegex(ValueError, "cadence gap"):
                evidence.check_hop(samples, marks, "fc2", "first", 0, 6000)

    def test_monitor_cli_accepts_option_like_command_arguments(self):
        args = evidence.build_parser().parse_args([
            "monitor", "samples.jsonl", "stop",
            "--local-arg=env", "--local-arg=BRIQYARD_URL=http://127.0.0.1:7420",
            "--local-arg=briqyard", "--local-arg=machine", "--local-arg=exec",
            "--local-arg=--no-wake", "--local-arg=m_abc", "--local-arg=--",
            "--local-arg=/bin/true",
            "--remote-arg=/tmp/second-host", "--remote-arg=env",
            "--remote-arg=BRIQYARD_URL=http://127.0.0.1:7420",
            "--remote-arg=briqyard", "--remote-arg=machine", "--remote-arg=exec",
            "--remote-arg=--no-wake", "--remote-arg=m_def", "--remote-arg=--",
            "--remote-arg=/bin/true",
        ])
        self.assertEqual(args.local_arg, [
            "env", "BRIQYARD_URL=http://127.0.0.1:7420", "briqyard", "machine",
            "exec", "--no-wake", "m_abc", "--", "/bin/true",
        ])
        self.assertEqual(args.remote_arg, [
            "/tmp/second-host", "env", "BRIQYARD_URL=http://127.0.0.1:7420",
            "briqyard", "machine", "exec", "--no-wake", "m_def", "--", "/bin/true",
        ])


if __name__ == "__main__":
    unittest.main()
