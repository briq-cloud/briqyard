import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml


HERE = Path(__file__).parent
TOOL = HERE / "qualification-case.py"
SUITE = (HERE / "qualify.sh").read_text()
STEPS = yaml.safe_load((HERE.parent / ".github/workflows/native.yml").read_text())["jobs"]["more-suites"]["steps"]


class QualificationCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.private = self.root / "cases"
        self.private.mkdir(mode=0o700)
        self.env = {**os.environ, "RUNNER_TEMP": str(self.root),
                    "QUAL_CASE_DIR": str(self.private)}

    def call(self, *args):
        result = subprocess.run([sys.executable, "-I", TOOL, *args], env=self.env,
                                text=True, capture_output=True, timeout=3, check=True)
        self.assertEqual(result.stderr, "")
        return result.stdout

    def receipt(self):
        return json.loads(self.call("publish"))

    def test_first_failure_survives_other_checks_and_cleanup(self):
        for args in (("stage", "setup"), ("stage", "active"),
                     ("fail", "backup_catalog"), ("fail", "security_checks"),
                     ("stage", "done")):
            self.assertEqual(self.call(*args), "")
        self.assertEqual(self.receipt(), {"failure_id": "backup_catalog"})

    def test_independent_stage_fallbacks(self):
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})
        for stage, result in (("setup", "setup"), ("active", "unknown"),
                              ("cleanup", "teardown"), ("done", "unknown")):
            self.call("stage", stage)
            self.assertEqual(self.receipt(), {"failure_id": result})

    def test_sensitive_failure_has_no_subcase(self):
        self.call("fail", "security_checks")
        self.assertEqual(self.receipt(), {"failure_id": "security_checks"})

    def test_unreviewed_id_is_unknown_not_a_free_string(self):
        self.call("fail", "not_a_case\n::error::private")
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})
        self.call("fail", "backup_catalog")
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})

    def test_corrupt_and_nonregular_receipts_are_not_read_as_cases(self):
        path = self.private / "first"
        for raw in (b"", b"not_a_case\n", b"backup_catalog", b"backup_catalog\nextra\n",
                    b"x" * 65536, b"backup_catalog\n\xff"):
            path.write_bytes(raw)
            path.chmod(0o600)
            self.assertEqual(self.receipt(), {"failure_id": "unknown"})
        path.unlink()
        other = self.root / "elsewhere"
        other.write_bytes(b"backup_catalog\n")
        other.chmod(0o600)
        path.symlink_to(other)
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})
        self.call("fail", "security_checks")
        self.assertEqual(other.read_bytes(), b"backup_catalog\n")
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})

    def test_missing_unusable_and_redirected_directory(self):
        self.private.rmdir()
        for _ in range(2):
            self.call("fail", "security_checks")
            self.assertEqual(self.receipt(), {"failure_id": "unknown"})
            if not self.private.exists():
                self.private.write_text("not a directory")
        self.private.unlink()
        self.private.symlink_to(self.root, target_is_directory=True)
        self.call("fail", "security_checks")
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})
        self.assertFalse((self.root / "first").exists())

    def test_unwritable_receipt_does_not_replace_the_suite_exit(self):
        self.private.chmod(0o500)
        result = self.synthetic('QUAL_CASE=backup_catalog check "fixture" false; exit 23')
        self.assertEqual(result.returncode, 23)
        self.assertEqual(self.receipt(), {"failure_id": "unknown"})

    def synthetic(self, body, cleanup=":"):
        note = SUITE[SUITE.index("qual_note()"):SUITE.index("\nqual_note stage setup")]
        checks = SUITE[SUITE.index("pass=0; fail=0"):SUITE.index("\napi()")]
        enter = SUITE[SUITE.index("cleanup() {"):SUITE.index('  echo "cleanup"')]
        leave = SUITE[SUITE.index('  suite_early_end "$rc"'):SUITE.index("trap cleanup EXIT")]
        script = '\n'.join(('set -euo pipefail', note, 'qual_note stage setup',
                            checks, enter, cleanup, leave, 'trap cleanup EXIT', body))
        return subprocess.run(["bash", "-c", script], env={**self.env, "HERE": str(HERE)},
                              capture_output=True, text=True, timeout=5)

    def test_real_check_helpers_keep_eval_scope_and_first_direct_failure(self):
        result = self.synthetic('''qual_note stage active
value=outer
QUAL_CASE=create_state check "example" '[ "$1" = example ] && [ "$#" = 2 ] && [ -n "$2" ] && value=inner'
[ "$value" = outer ]
QUAL_CASE=security_checks bad "arbitrary /path/and-arguments"
QUAL_CASE=backup_catalog check "another description" 'exit 19'
suite_summary''')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("passed 1, failed 2", result.stdout)
        self.assertEqual(self.receipt(), {"failure_id": "security_checks"})

    def test_aborts_dont_name_the_last_started_check(self):
        for body, cleanup, rc, case in (
                ("exit 12", ":", 12, "setup"),
                ('qual_note stage active; QUAL_CASE=backup_catalog check "ok" true; exit 17', ":", 17, "unknown"),
                ("qual_note stage active; exit 0", ":", 1, "unknown"),
                ("qual_note stage active; suite_summary", "exit 44", 44, "teardown"),
                ("qual_note stage active; skip synthetic; suite_summary", ":", 1, "unknown"),
                ("qual_note stage active; skip synthetic; ALLOW_SKIPPED=1 suite_summary", ":", 0, "unknown"),
                ("qual_note stage active; suite_summary", ":", 0, "unknown")):
            with self.subTest(body=body, cleanup=cleanup):
                for marker in self.private.iterdir():
                    marker.unlink()
                self.assertEqual(self.synthetic(body, cleanup).returncode, rc)
                self.assertEqual(self.receipt(), {"failure_id": case})
                self.assertFalse((self.private / "first").exists())

    def test_closed_source_ids_cover_checks_and_direct_failures(self):
        cases = runpy.run_path(str(TOOL))["CASES"]
        seen = []
        for line in SUITE.splitlines():
            if line.lstrip().startswith("#") or line.startswith("check(){"):
                continue
            for call in re.finditer(r'(?<!\S)(check|bad) "', line):
                match = re.search(r"\bQUAL_CASE=([a-z_]+) $", line[:call.start()])
                self.assertIsNotNone(match, line)
                seen.append(match[1])
        self.assertEqual(set(seen), set(cases) - {"unknown"})
        operational = [name for name in seen if name != "security_checks"]
        self.assertEqual(len(operational), len(set(operational)))
        sensitive = SUITE.split('echo "== the host is protected', 1)[1].split('echo "== chaos:', 1)[0]
        self.assertEqual(set(re.findall("QUAL_CASE=([a-z_]+)", sensitive)), {"security_checks"})

    def test_workflow_publishes_one_clean_file_and_keeps_pipeline_statuses(self):
        run = next(s for s in STEPS if s.get("id") == "suite")["run"]
        publish = next(s for s in STEPS if s.get("id") == "qualification_case")
        upload = next(s for s in STEPS if s.get("name") == "Upload qualification failure ID")
        for step in (publish, upload):
            for guard in ("failure()", "!cancelled()", "matrix.suite == 'qualification'"):
                self.assertIn(guard, step["if"])
            self.assertTrue(step["continue-on-error"])
        self.assertEqual(upload["with"]["path"], "${{ steps.qualification_case.outputs.file }}")
        work = self.root / "work"
        harness = work / ".native-harness" / "hack"
        harness.mkdir(parents=True)
        shutil.copy(TOOL, harness)
        shell = harness / "native-ci-more.sh"
        tee = self.root / "tee"
        tee.write_text('#!/bin/sh\n/bin/cat >/dev/null\nexit "$FAKE_TEE_RC"\n')
        tee.chmod(0o700)
        shell.write_text('python3 -I .native-harness/hack/qualification-case.py fail security_checks\nexit "$FAKE_SUITE_RC"\n')
        env = {**self.env, "PATH": str(self.root) + ":" + os.environ["PATH"], "NATIVE_SUITE": "qualification",
               "GITHUB_OUTPUT": str(self.root / "output"), "GITHUB_ENV": str(self.root / "env"),
               "GITHUB_STEP_SUMMARY": str(self.root / "summary")}
        for suite, writer, expected in ((0, 0, 0), (13, 0, 13), (0, 27, 27), (13, 27, 27)):
            result = subprocess.run(["bash", "-e", "-c", run], cwd=work,
                                    env={**env, "FAKE_TEE_RC": str(writer), "FAKE_SUITE_RC": str(suite)},
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, expected)
        case_dir = Path(env["GITHUB_ENV"]).read_text().splitlines()[-1].split("=", 1)[1]
        for outcome, expected in (("skipped", "setup"), ("failure", "security_checks")):
            subprocess.run(["bash", "-e", "-c", publish["run"]], cwd=work,
                           env={**env, "QUAL_CASE_DIR": case_dir, "SUITE_OUTCOME": outcome},
                           check=True, timeout=5)
            file = Path(Path(env["GITHUB_OUTPUT"]).read_text().splitlines()[-1].removeprefix("file="))
            self.assertEqual(list(file.parent.iterdir()), [file])
            self.assertEqual(file.name, "qualification-case.json")
            self.assertEqual(json.loads(file.read_text()), {"failure_id": expected})
            self.assertEqual(json.loads(Path(env["GITHUB_STEP_SUMMARY"]).read_text().splitlines()[-1]),
                             {"failure_id": expected})
        (work / "hack").mkdir()
        shutil.copy(TOOL, work / "hack")
        (work / "native-logs").rmdir()
        (work / "native-logs").touch()
        result = subprocess.run(["bash", "-e", "-c", run], cwd=work, env=env,
                                capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.env["QUAL_CASE_DIR"] = Path(env["GITHUB_ENV"]).read_text().splitlines()[-1].split("=", 1)[1]
        self.assertEqual(self.receipt(), {"failure_id": "setup"})


if __name__ == "__main__":
    unittest.main()
