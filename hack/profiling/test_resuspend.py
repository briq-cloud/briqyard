import pathlib
import tempfile
import unittest

from resuspend import traced_syscalls


class SyscallTimingTest(unittest.TestCase):
    def test_separates_inclusive_write_and_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = pathlib.Path(tmp) / "trace"
            prefix.with_suffix(".17").write_text(
                '17 1812345678.000011 write(33</jail/snap.mem>, ""..., 2097152) = 2097152 <0.125000>\n'
                '17 1812345678.125013 write(33</jail/snap.mem>, ""..., 2097152) = 2097152 <0.300000>\n'
                '17 1812345678.425018 fsync(33</jail/snap.mem>) = 0 <0.011000>\n'
            )
            prefix.with_suffix(".22").write_text(
                '22 1812345678.436019 fsync(5</jail/data>) = 0 <0.050000>\n'
                '17 1812345678.486019 fsync(19</jail/unrelated>) = 0 <0.200000>\n'
            )
            self.assertEqual(traced_syscalls(prefix), {
                "snap.mem_write_including_faults_us": 425000,
                "snap.mem_sync_us": 11000,
                "data_sync_us": 50000,
            })

    def test_rejects_trace_without_successful_memory_sync(self):
        with tempfile.TemporaryDirectory() as tmp:
            prefix = pathlib.Path(tmp) / "trace"
            prefix.with_suffix(".17").write_text(
                '17 1812345678.000011 write(33</jail/snap.mem>, ""..., 2097152) = 2097152 <0.125000>\n'
            )
            with self.assertRaises(RuntimeError):
                traced_syscalls(prefix)


if __name__ == "__main__":
    unittest.main()
