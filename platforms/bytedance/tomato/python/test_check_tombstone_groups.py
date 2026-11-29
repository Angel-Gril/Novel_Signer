import gzip
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from check_tombstone_groups import crash_site, group_reports


PROCESS = "sample.reader"
RAW = b"""*** *** ***
ABI: 'x86_64'
pid: 11, tid: 11, name: reader  >>> sample.reader <<<
signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0
backtrace:
    #00 pc 001a /system/lib64/libexample.so (worker+20) (BuildId: abcd)
    #01 pc 002b /system/lib64/libother.so (caller)
"""
WRAPPER = b"Process: sample.reader\nPID: 11\n\n"


class TombstoneTests(unittest.TestCase):
    def test_plain_and_preinitialized_dropbox(self):
        result = crash_site(BytesIO(RAW), PROCESS)
        self.assertEqual(result, (("x86_64", "SIGSEGV", "SEGV_MAPERR", "/system/lib64/libexample.so",
                                   26, "abcd"), True))
        early = RAW.replace(b">>> sample.reader", b">>> <pre-initialized>")
        self.assertEqual(crash_site(BytesIO(WRAPPER + early), PROCESS), result)
        for data in (early, WRAPPER.replace(b"11", b"12") + early,
                     WRAPPER + RAW.replace(b">>> sample.reader", b">>> sample.reader:service"),
                     b"Process: sample.other\n" + WRAPPER + early):
            with self.subTest(data=data), self.assertRaises(ValueError):
                crash_site(BytesIO(data), PROCESS)

    def test_does_not_use_another_threads_backtrace(self):
        header, frames = RAW.split(b"backtrace:", 1)
        second = b"--- --- ---\npid: 11, tid: 25, name: helper  >>> sample.reader <<<\nbacktrace:" + frames
        for damaged in (header, header + second, header + b"backtrace:\n" + second,
                        RAW.replace(b"#00", b"#01"), RAW.replace(b"/system/lib64/libexample.so", b"<unknown>")):
            with self.subTest(damaged=damaged), self.assertRaises(ValueError):
                crash_site(BytesIO(damaged), PROCESS)

    def test_background_fault_with_a_later_main_thread_stack(self):
        fault = RAW.replace(b"tid: 11, name: reader", b"tid: 25, name: helper")
        main = (b"--- --- ---\npid: 11, tid: 11, name: reader  >>> sample.reader <<<\n"
                b"backtrace:\n    #00 pc 0042 /system/lib64/libbinder.so (waitForResponse)\n")
        site, is_main = crash_site(BytesIO(fault + b"\n" + main), PROCESS)
        self.assertFalse(is_main)
        self.assertEqual(site, crash_site(BytesIO(RAW), PROCESS)[0])

    def test_group_identity_and_input_ordinals(self):
        samples = [RAW, gzip.compress(RAW.replace(b"tid: 11", b"tid: 25").replace(b"001a", b"1A")),
                   RAW.replace(b"001a", b"001b"), RAW.replace(b"/system/", b"/vendor/"),
                   RAW.replace(b"abcd", b"dcba"), RAW.replace(b" (BuildId: abcd)", b""),
                   RAW.replace(b"x86_64", b"arm64"), RAW.replace(b"SEGV_MAPERR", b"SEGV_ACCERR")]
        with TemporaryDirectory() as tmp:
            paths = [Path(tmp) / str(i) for i in range(len(samples))]
            for path, data in zip(paths, samples):
                path.write_bytes(data)
            groups = group_reports(paths, PROCESS)
        self.assertEqual([g["inputs"] for g in groups], [[1, 2], [3], [4], [5], [6], [7], [8]])
        self.assertEqual(groups[0]["module"], "libexample.so")
        self.assertEqual(groups[0]["main_threads"], 1)

    def test_duplicate_or_truncated_gzip_fails_cli_without_partial_result(self):
        command = [sys.executable, "-B", str(Path(__file__).with_name("check_tombstone_groups.py")),
                   "--process", PROCESS]
        with TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "plain", Path(tmp) / "compressed"
            first.write_bytes(RAW)
            for data in (gzip.compress(RAW), gzip.compress(RAW)[:-7]):
                second.write_bytes(data)
                result = subprocess.run([*command, first, second], capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn("UNVERIFIED: input 2:", result.stderr)

    def test_callers_split_groups_at_the_requested_depth(self):
        samples = [
            RAW, gzip.compress(RAW.replace(b"(caller)", b"(another_symbol)")),
            RAW.replace(b"002b", b"002c"), RAW.replace(b"/system/lib64/libother", b"/vendor/lib64/libother"),
            RAW.replace(b"(caller)", b"(caller) (BuildId: ef12)"),
        ]
        with TemporaryDirectory() as tmp:
            paths = [Path(tmp) / str(i) for i in range(len(samples))]
            for path, data in zip(paths, samples):
                path.write_bytes(data)
            default = group_reports(paths, PROCESS)
            self.assertEqual(default, group_reports(paths, PROCESS, 1))
            self.assertEqual(default[0]["inputs"], [1, 2, 3, 4, 5])
            result = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).with_name("check_tombstone_groups.py")),
                 "--process", PROCESS, "--frames", "2", *paths], capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([g["inputs"] for g in json.loads(result.stdout)], [[1, 2], [3], [4], [5]])

    def test_requires_consecutive_frames_from_the_faulting_thread(self):
        first_only = RAW.partition(b"    #01")[0]
        another_thread = (b"--- --- ---\npid: 11, tid: 25, name: worker  >>> sample.reader <<<\n"
                          b"backtrace:\n    #00 pc 002b /system/lib64/libother.so\n")
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "report"
            for data in (first_only, first_only + another_thread, RAW.replace(b"#01", b"#02"),
                         RAW.replace(b"#01", b"#00"), RAW.replace(b"/system/lib64/libother.so", b"<unknown>")):
                with self.subTest(data=data):
                    path.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, "input 1: expected a file-backed frame #01"):
                        group_reports([path], PROCESS, 2)

    def test_nonpositive_depth_is_rejected_before_opening_reports(self):
        for depth in (0, -1):
            with self.subTest(depth=depth), self.assertRaisesRegex(ValueError, "frame count must be positive"):
                group_reports([], PROCESS, depth)
