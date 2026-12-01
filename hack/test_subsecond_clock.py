#!/usr/bin/env python3
"""Timing scripts never format sub-second digits with date (uutils date on Ubuntu 26.04 renders
%1N..%8N from the unpadded nanoseconds: up to 900 ms late and sometimes backwards)."""
import re
import subprocess
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NARROW_N = re.compile(r"%[1-8]N")


class SubsecondClockTests(unittest.TestCase):
    def test_no_script_formats_a_width_under_nine_nanosecond_digits(self):
        files = subprocess.run(["git", "ls-files", "hack", ".github"], cwd=ROOT, check=True,
                               capture_output=True, text=True).stdout.split()
        offenders = []
        for name in files:
            path = ROOT / name
            if path == Path(__file__).resolve() or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            offenders += [f"{name}:{n}" for n, line in enumerate(text.splitlines(), 1)
                          if NARROW_N.search(line)]
        self.assertEqual(offenders, [], "use $EPOCHREALTIME or a full-width %N")

    def test_qualify_now_ms_is_monotonic_and_matches_the_clock(self):
        line = next(l for l in (ROOT / "hack/qualify.sh").read_text().splitlines()
                    if l.startswith("now_ms()"))
        out = subprocess.run(
            ["bash", "-c", f"{line}\nfor i in $(seq 3000); do now_ms; done"],
            check=True, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "de_DE.UTF-8"},
        ).stdout.split()
        values = [int(v) for v in out]
        self.assertEqual(len(values), 3000)
        self.assertEqual(values, sorted(values))
        self.assertLess(abs(values[0] - time.time_ns() // 10**6), 5000)
        self.assertTrue(all(len(str(v)) == 13 for v in values))


if __name__ == "__main__":
    unittest.main()
