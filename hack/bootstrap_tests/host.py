import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import unittest

import yaml

from .support import DROPPED, HACK, HELPERS, SCRIPT


POOL_KEY = "pool_key() {" + SCRIPT.split("\npool_key() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n"


class DroppedNestedClass(unittest.TestCase):
    """A run that does not name the class must not turn it off (ADR 0088)."""

    def check(self, config, nested):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "config.yaml"
            if config is not None:
                path.write_text(yaml.safe_dump(config))
            return subprocess.run(["bash", "-c", DROPPED + 'refuse_dropped_nested "$1"; echo ok', "x", str(path)],
                                  env=dict(os.environ, NESTED=nested), text=True, capture_output=True)

    def test_a_configuration_that_serves_nested_refuses_a_run_without_the_variable(self):
        served = {"token": "t", "runtime_classes": {"nested": {"kernel": "/k", "modules": "/m", "nested": True}}}
        result = self.check(served, "0")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("BRIQYARD_RUNTIME_CLASSES=nested", result.stdout)
        self.assertNotIn("ok", result.stdout.splitlines())

    def test_the_variable_a_plain_config_or_no_config_pass(self):
        served = {"runtime_classes": {"nested": {"kernel": "/k", "modules": "/m", "nested": True}}}
        for config, nested in ((served, "1"), ({"token": "t"}, "0"), (None, "0"),
                               ({"runtime_classes": {"other": {"kernel": "/k", "modules": "/m"}}}, "0")):
            result = self.check(config, nested)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("ok", result.stdout.splitlines())


class UnknownClass(unittest.TestCase):
    """A class the release does not build is refused first, before the script touches the host."""

    def test_an_unknown_class_name_refuses_before_anything_runs(self):
        for classes in ("bogus", "nested,bogus"):
            result = subprocess.run(["bash", str(HACK / "bootstrap-host.sh")],
                                    env=dict(os.environ, BRIQYARD_RUNTIME_CLASSES=classes),
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("bogus is not a class the release builds", result.stdout)
            self.assertNotIn("==", result.stdout)


class InstallerLock(unittest.TestCase):
    def test_installers_serialize_through_handover_and_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            private = root / "private"
            staging = root / "staging"
            staging.mkdir()
            first_script = HELPERS + r'''
runtime_install_lock "$1"
new="$2"; candidate=""; rollback=""; activation_pending=0; rollback_ready=0
trap 'set +e; printf "cleanup\n"; read -r gate; false; cleanup_runtime_install' EXIT
printf 'preflight\n'
read -r gate
false
'''
            second_script = HELPERS + r'''
runtime_install_lock "$1"
[ ! -e "$2" ] || exit 3
printf 'second-installed\n'
'''
            first = subprocess.Popen(["bash", "-c", first_script, "first", str(private), str(staging)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            second = None
            try:
                self.assertEqual(first.stdout.readline(), "preflight\n")
                second = subprocess.Popen(["bash", "-c", second_script, "second", str(private), str(staging)],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.assertEqual(select.select([second.stdout], [], [], .15)[0], [])
                first.stdin.write("handover done\n"); first.stdin.flush()
                self.assertEqual(first.stdout.readline(), "cleanup\n")
                self.assertEqual(select.select([second.stdout], [], [], .15)[0], [])
                first.stdin.write("cleanup allowed\n"); first.stdin.flush()
                _, error = first.communicate(timeout=10)
                self.assertEqual(first.returncode, 1, error)
                output, error = second.communicate(timeout=10)
                self.assertEqual(second.returncode, 0, error)
                self.assertEqual(output, "second-installed\n")
                self.assertEqual(private.stat().st_mode & 0o777, 0o700)
                self.assertEqual((private / "runtime-install.lock").stat().st_mode & 0o777, 0o600)
            finally:
                for child in (first, second):
                    if child and child.poll() is None:
                        child.kill()
                        child.communicate(timeout=10)

    def test_symlink_lock_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            target = root / "target"
            target.write_text("unchanged")
            (root / "runtime-install.lock").symlink_to(target)
            result = subprocess.run(["bash", "-c", HELPERS + '\nruntime_install_lock "$1"', "lock", str(root)],
                                    text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(target.read_text(), "unchanged")


class PoolKeyRetry(unittest.TestCase):
    def run_key(self, outcomes):
        """pool_key against a curl which answers one outcome per call: a curl exit status, or an HTTP status."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "script").write_text("\n".join(outcomes) + "\n")
            (tmp / "curl").write_text(
                '#!/bin/bash\ncat >/dev/null\necho x >> "$DIR/calls"\necho "$*" > "$DIR/args"\n'
                'n=$(wc -l < "$DIR/calls"); o=$(sed -n "${n}p" "$DIR/script")\n'
                'case "$o" in\n'
                '  e*) exit "${o#e}" ;;\n'
                '  t*) printf \'{"error":"no"}\\n%s\' "${o#t}"; exit 28 ;;\n'
                '  2*) printf \'{"key":"k"}\\n%s\' "$o" ;;\n'
                '  *) printf \'{"error":"no"}\\n%s\' "$o" ;;\n'
                'esac\n'
            )
            (tmp / "sleep").write_text("#!/bin/bash\n")
            for name in ("curl", "sleep"):
                (tmp / name).chmod(0o755)
            code = POOL_KEY + "\npool_key\n"
            env = {"PATH": f"{tmp}:{os.environ['PATH']}", "DIR": str(tmp), "FLEET_URL": "http://f", "BRIQYARD_TOKEN": "t",
                   "API_TOKEN": "t", "advertise": "https://x"}
            result = subprocess.run(["bash", "-c", code], env=env, capture_output=True, text=True)
            calls = (tmp / "calls").read_text().count("x") if (tmp / "calls").exists() else 0
            self.args = (tmp / "args").read_text() if (tmp / "args").exists() else ""
            return result, calls

    def test_two_timeouts_then_the_key(self):
        result, calls = self.run_key(["e28", "e28", "200"])
        self.assertEqual(result.stdout, "k\n", result.stderr)
        self.assertEqual(calls, 3)

    def test_three_timeouts_fail(self):
        result, calls = self.run_key(["e28", "e28", "e28"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("attempt 3 of 3", result.stderr)
        self.assertEqual(calls, 3)

    def test_a_refused_connection_and_a_5xx_are_retried(self):
        result, calls = self.run_key(["e7", "503", "200"])
        self.assertEqual(result.stdout, "k\n", result.stderr)
        self.assertEqual(calls, 3)

    def test_a_4xx_fails_at_once(self):
        for status in ("400", "401", "403", "404", "409"):
            result, calls = self.run_key([status, "200"])
            self.assertNotEqual(result.returncode, 0, status)
            self.assertEqual(result.stdout, "", status)
            self.assertIn(f"HTTP {status}, not retried", result.stderr)
            self.assertEqual(calls, 1, status)

    def test_a_4xx_then_a_body_timeout_is_still_final(self):
        # HTTP 403 seen, then curl gave up on the body: status 403 and exit 28.
        for status in ("t400", "t403", "t404"):
            result, calls = self.run_key([status, "200"])
            self.assertNotEqual(result.returncode, 0, status)
            self.assertIn(f"HTTP {status[1:]}, not retried", result.stderr)
            self.assertEqual(calls, 1, status)

    def test_a_5xx_then_a_body_timeout_is_retried(self):
        result, calls = self.run_key(["t503", "200"])
        self.assertEqual(result.stdout, "k\n", result.stderr)
        self.assertEqual(calls, 2)

    def test_the_limit_outlasts_the_fleets_longest_wait(self):
        # key turn 30 s + publication turn 30 s + the write 30 s (hosts.rs, backup.rs).
        result, _ = self.run_key(["200"])
        limit = int(re.search(r"--max-time (\d+)", self.args).group(1))
        self.assertGreaterEqual(limit, 30 + 30 + 30 + 10)
        self.assertLessEqual(3 * limit, 600)  # three tries stay far under the 1800 s of the SSH session

    def test_a_curl_failure_which_is_not_the_network_fails_at_once(self):
        result, calls = self.run_key(["e60", "200"])  # certificate
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls, 1)


CPU_PERFORMANCE = ("fail() { echo \"   $*\" >&2; exit 1; }\n" + "cpu_performance() {"
                   + SCRIPT.split("\ncpu_performance() {", 1)[1].split("\n}\n", 1)[0] + "\n}\n")


class CpuPerformance(unittest.TestCase):
    """Boost and the performance governor now, and a tmpfiles rule for every boot (ADR 0150)."""

    def run_in(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, value in files.items():
                path = root / "sys/devices/system/cpu" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(value + "\n")
            conf = root / "etc/tmpfiles.d/briqyard-cpu.conf"
            result = subprocess.run(["bash", "-c", CPU_PERFORMANCE + 'cpu_performance "$1" "$2"', "x",
                                     str(root / "sys"), str(conf)], text=True, capture_output=True)
            after = {name: (root / "sys/devices/system/cpu" / name).read_text().strip() for name in files}
            return result, after, conf.read_text() if conf.exists() else None

    def test_an_amd_host_boosts_and_runs_every_policy_at_performance(self):
        result, after, conf = self.run_in({"cpufreq/boost": "0", "cpufreq/policy0/scaling_governor": "powersave",
                                           "cpufreq/policy1/scaling_governor": "powersave"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("boost on, governor performance", result.stdout)
        self.assertEqual(after, {"cpufreq/boost": "1", "cpufreq/policy0/scaling_governor": "performance",
                                 "cpufreq/policy1/scaling_governor": "performance"})
        self.assertEqual(conf, "w /sys/devices/system/cpu/cpufreq/boost - - - - 1\n"
                               "w /sys/devices/system/cpu/cpufreq/policy*/scaling_governor - - - - performance\n")

    def test_an_intel_host_turns_turbo_on(self):
        result, after, conf = self.run_in({"intel_pstate/no_turbo": "1", "cpufreq/policy0/scaling_governor": "powersave"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(after["intel_pstate/no_turbo"], "0")
        self.assertIn("w /sys/devices/system/cpu/intel_pstate/no_turbo - - - - 0\n", conf)
        self.assertNotIn("cpufreq/boost", conf)

    def test_a_host_without_cpufreq_writes_no_rule(self):
        result, _, conf = self.run_in({"online": "0-3"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("boost n/a, governor n/a", result.stdout)
        self.assertIsNone(conf)

    def test_a_refused_boost_warns_and_the_install_goes_on(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cpu = root / "sys/devices/system/cpu"
            (cpu / "cpufreq/boost").mkdir(parents=True)
            (cpu / "cpufreq/policy0").mkdir(parents=True)
            (cpu / "cpufreq/policy0/scaling_governor").write_text("powersave\n")
            conf = root / "etc/tmpfiles.d/briqyard-cpu.conf"
            result = subprocess.run(["bash", "-c", CPU_PERFORMANCE + 'cpu_performance "$1" "$2"', "x",
                                     str(root / "sys"), str(conf)], text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("warning: the kernel refuses boost", result.stdout)
            self.assertIn("boost off, governor performance", result.stdout)
            self.assertIn("cpufreq/boost - - - - 1", conf.read_text())

KERNEL = ("fail() { echo \"   $*\" >&2; exit 1; }\n" + "kernel_packages() {"
          + SCRIPT.split("\nkernel_packages() {", 1)[1].split('\nif [ -n "$KERNEL_ONLY" ]', 1)[0])


class HoldKernel(unittest.TestCase):
    """A host kernel or microcode change refuses every memory template sealed before it (ADR 0154)."""

    RELEASE = "7.0.0-44-generic"
    PACKAGES = [
        "installed linux-generic", "installed linux-image-generic", "installed linux-headers-generic",
        "installed linux-image-unsigned-generic", "installed linux-image-generic-hwe-26.04",
        "installed linux-generic-hwe-26.04-edge", "installed linux-image-generic-edge",
        "installed linux-image-7.0.0-44-generic", "installed linux-image-unsigned-7.0.0-44-generic",
        "installed linux-modules-7.0.0-44-generic", "installed linux-modules-extra-7.0.0-44-generic",
        "installed linux-headers-7.0.0-44-generic", "installed intel-microcode", "installed amd64-microcode",
        "installed linux-image-virtual", "installed linux-image-7.0.0-43-generic", "installed linux-firmware",
        "installed linux-libc-dev", "installed linux-tools-common", "installed curl",
        "config-files linux-image-7.0.0-40-generic", "not-installed linux-kernel-headers",
    ]
    SELECTED = [
        "amd64-microcode", "intel-microcode", "linux-generic", "linux-generic-hwe-26.04-edge",
        "linux-headers-7.0.0-44-generic", "linux-headers-generic", "linux-image-7.0.0-44-generic",
        "linux-image-generic", "linux-image-generic-edge", "linux-image-generic-hwe-26.04",
        "linux-image-unsigned-7.0.0-44-generic", "linux-image-unsigned-generic",
        "linux-modules-7.0.0-44-generic", "linux-modules-extra-7.0.0-44-generic",
    ]

    def run_in(self, snippet, packages=PACKAGES, kernels=(f"vmlinuz-{RELEASE}",), release=RELEASE, holds="",
               dpkg_fails=False, hold_fails=False, install_fails=False, boot=True, runs=1):
        """A snippet under set -euo pipefail, against a dpkg-query, an apt-mark and an apt-get that keep their state in files."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "bin").mkdir()
            if boot:
                (root / "boot").mkdir()
            for kernel in kernels:
                (root / "boot" / kernel).write_text("")
            (root / "packages").write_text("".join(line + "\n" for line in packages))
            (root / "held").write_text(holds)
            (root / "calls").write_text("")
            record = "true" if hold_fails else 'for p; do grep -qx "$p" "$ROOT/held" || echo "$p" >> "$ROOT/held"; done'
            scripts = {
                "dpkg-query": "exit 2" if dpkg_fails else 'cat "$ROOT/packages"',
                "apt-mark": 'case $1 in\n  hold) shift; ' + record + ' ;;\n  unhold) shift; for p; do sed -i "/^$p$/d" "$ROOT/held"; done ;;'
                            '\n  showhold) cat "$ROOT/held" ;;\nesac',
                "apt-get": 'echo "apt-get $*" >> "$ROOT/calls"; ' + ("exit 100" if install_fails else "true"),
            }
            for name, body in scripts.items():
                (root / "bin" / name).write_text("#!/bin/sh\n" + body + "\n")
                (root / "bin" / name).chmod(0o755)
            env = dict(os.environ, ROOT=str(root), PATH=f"{root / 'bin'}:{os.environ['PATH']}")
            results = [subprocess.run(["bash", "-c", "set -euo pipefail\n" + KERNEL + "\n" + snippet, "x", release, str(root / "boot")],
                                      env=env, text=True, capture_output=True) for _ in range(runs)]
            return results[-1], (root / "held").read_text().split(), (root / "calls").read_text().splitlines()

    def test_list_prints_the_kernel_and_microcode_packages_and_nothing_else(self):
        result, held, _ = self.run_in('kernel_only list "$1" "$2"')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(result.stdout.split()), self.SELECTED)
        self.assertEqual(result.stderr.strip(), "running 7.0.0-44-generic, next boot 7.0.0-44-generic")
        self.assertEqual(held, [])

    def test_hold_holds_that_selection_and_a_second_run_changes_nothing(self):
        result, held, _ = self.run_in('kernel_only hold "$1" "$2"', runs=2)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(held), self.SELECTED)
        self.assertIn("held at 7.0.0-44-generic:", result.stdout)

    def test_another_flavour_selects_its_own_metapackages(self):
        result, held, _ = self.run_in(
            'kernel_only hold "$1" "$2"',
            ["installed linux-image-virtual", "installed linux-virtual", "installed linux-image-generic",
             "installed linux-image-7.0.0-44-virtual"], release="7.0.0-44-virtual", kernels=["vmlinuz-7.0.0-44-virtual"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(held), ["linux-image-7.0.0-44-virtual", "linux-image-virtual", "linux-virtual"])

    def test_a_host_with_nothing_to_hold_passes(self):
        result, held, _ = self.run_in('kernel_hold "$1"', ["installed linux-firmware", "installed curl"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no kernel package to hold", result.stdout)
        self.assertEqual(held, [])

    def test_a_dpkg_query_that_fails_is_not_an_empty_host(self):
        result, held, _ = self.run_in('kernel_hold "$1"', dpkg_fails=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("dpkg-query cannot list the installed packages", result.stderr)
        self.assertEqual(held, [])

    def test_a_hold_which_did_not_take_fails(self):
        result, _, _ = self.run_in('kernel_hold "$1"', hold_fails=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("is not held after apt-mark hold", result.stderr)

    def test_a_newer_installed_kernel_warns(self):
        result, _, _ = self.run_in('kernel_pending "$1" "$2"', kernels=[
            f"vmlinuz-{self.RELEASE}", "vmlinuz-7.0.0-45-generic", "vmlinuz-7.0.0-45-generic.efi.signed", "vmlinuz-7.0.0-9-generic"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("warning: kernel 7.0.0-45-generic is installed and the next reboot boots it", result.stdout)
        self.assertIn("A host kernel change", result.stdout)

    def test_the_running_kernel_as_the_newest_does_not_warn(self):
        for kernels in ([f"vmlinuz-{self.RELEASE}", "vmlinuz-7.0.0-9-generic", "vmlinuz-7.0.0-44-generic.efi.signed"], []):
            result, _, _ = self.run_in('kernel_pending "$1" "$2"', kernels=kernels)
            self.assertEqual((result.returncode, result.stdout), (0, ""), result.stderr)

    def test_a_boot_directory_that_cannot_be_read_fails(self):
        result, _, _ = self.run_in('kernel_pending "$1" "$2"', boot=False, kernels=[])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("cannot read", result.stderr)

    def test_upgrade_installs_the_selection_by_name_and_holds_it_again(self):
        result, held, calls = self.run_in('kernel_only upgrade "$1" "$2"', holds="linux-image-generic\nlinux-generic\n")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(held), self.SELECTED)
        install = [call for call in calls if call.startswith("apt-get install")]
        self.assertEqual(len(install), 1)
        self.assertEqual(sorted(install[0].split()[4:]), self.SELECTED)
        self.assertIn("the next reboot boots 7.0.0-44-generic", result.stdout)

    def test_a_failed_upgrade_holds_the_packages_again(self):
        result, held, _ = self.run_in('kernel_only upgrade "$1" "$2"', install_fails=True, holds="linux-generic\n")
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(sorted(held), self.SELECTED)

    def test_an_unknown_mode_is_refused(self):
        result, _, _ = self.run_in('kernel_only bogus "$1" "$2"')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("KERNEL_ONLY=bogus: list, hold or upgrade", result.stderr)
