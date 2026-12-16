import pathlib
import subprocess
import tempfile
import unittest


OWNER = pathlib.Path(__file__).with_name("enrollment-guest-owner.sh")
RETIREMENT = "permanent_retirement_of_an_emptied_real_guest_host"
ENROLLMENT = "withdrawn_host_enrollment_with_real_guests"


class EnrollmentOwner(unittest.TestCase):
    def test_old_hosted_harness_cannot_skip_enrollment_qualification(self):
        with tempfile.TemporaryDirectory() as tools:
            (pathlib.Path(tools) / "dirname").symlink_to("/usr/bin/dirname")
            for suite in ["fleet-two-hosts.sh", "fleet-restore.sh"]:
                for marker in ["", "unconfirmed", "owned-v1:"]:
                    result = subprocess.run(
                        ["/bin/bash", OWNER.with_name(suite)],
                        env={"RUNNER_ENVIRONMENT": "github-hosted",
                             "BRIQYARD_NATIVE_ENROLLMENT_QUALIFIED": marker, "PATH": tools},
                        capture_output=True, timeout=2,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(b"must qualify and clean up", result.stderr)

    def test_owner_retains_the_same_nonce_until_cleanup_on_every_exit(self):
        both = [RETIREMENT, ENROLLMENT]
        for mode, code, cases in [("normal", 0, both), ("child-failure", 17, both),
                                  ("terminate", 143, both), ("cleanup-failure", 1, both),
                                  ("retirement-failure", 19, [RETIREMENT]),
                                  ("retirement-terminate", 143, [RETIREMENT])]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                record = pathlib.Path(work) / "calls"
                result = subprocess.run(["bash", "-c", """
set -eu
source "$1"
enrollment_case() {
  printf '%s %s\\n' "$1" "$enrollment_run" >> "$record"
  case "$1:$mode" in
    permanent_retirement_of_an_emptied_real_guest_host:retirement-failure) return 19;;
    permanent_retirement_of_an_emptied_real_guest_host:retirement-terminate) kill -TERM "$$";;
    withdrawn_host_enrollment_with_real_guests:child-failure) return 17;;
    withdrawn_host_enrollment_with_real_guests:terminate) kill -TERM "$$";;
    cleanup_owned_enrollment_guests:cleanup-failure) return 1;;
  esac
}
mode=$2; record=$3
cleanup() { exit "$1"; }
own_two_host_exit
qualify_enrollment
[[ $enrollment_qualified =~ ^owned-v1:[0-9a-f]{32}$ ]]
""", "owner", OWNER, mode, record], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, code, result.stderr)
                entries = [s.split() for s in record.read_text().splitlines()]
                self.assertEqual([e[0] for e in entries[:len(cases)]], cases)
                self.assertTrue(all(e[0] == "cleanup_owned_enrollment_guests"
                                    for e in entries[len(cases):]))
                self.assertGreater(len(entries), len(cases))
                self.assertEqual(len({e[1] for e in entries}), 1)
                self.assertRegex(entries[0][1], "^[0-9a-f]{32}$")
