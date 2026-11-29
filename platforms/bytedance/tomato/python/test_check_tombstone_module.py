from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from check_tombstone_module import summarize
from test_check_tombstone_groups import PROCESS, RAW


MODULE = "/system/lib64/libexample.so"
MAP = b"""
stack:
    002a 0000 /system/lib64/libexample.so

memory map (3 entries): (fault address prefixed with --->)
    0000'1000-0000'1fff r-- 0 1000
--->Fault address falls at 0x2100 between mapped regions
--->0000'3000-0000'3fff r-x 0 1000 /system/lib64/libexample.so (deleted) (BuildId: abcd)
    0000'4000-0000'4fff r-x 0 1000 /system/lib64/libexample.so.bak
--------- log main
"""
WORKER = (b"--- " * 15 + b"---\npid: 11, tid: 12, name: worker  >>> sample.reader <<<\nbacktrace:\n"
          b"    #00 pc 0010 /system/lib64/libexample.so (deleted)\n"
          b"    #01 pc 0011 /system/lib64/libexample.so (work(int)+1)\n"
          b"    #02 pc 0012 /system/lib64/libexample.so.bak\n")
REPORT = RAW + MAP + WORKER


class TombstoneModuleTests(unittest.TestCase):
    def test_separates_frames_threads_and_map_rows(self):
        expected = dict(threads=2, map_rows=3, module_maps=1, fault_frames=1, other_threads=1, other_frames=2)
        self.assertEqual(summarize(REPORT, PROCESS, MODULE), expected)
        self.assertEqual(summarize(REPORT.replace(b"\n", b"\r\n"), PROCESS, MODULE), expected)

    def test_no_match_excludes_stack_words_log_text_and_similar_filenames(self):
        report = REPORT.replace(b"pc 001a /system/lib64/libexample.so", b"pc 001a /system/lib64/libother.so")
        report = report.replace(b"libexample.so (deleted)", b"libexample.so (archived).bak (deleted)")
        report = report.replace(b"libexample.so (work(int)+1)", b"libexample2.so (work(int)+1)")
        report = report.replace(b"--------- log main", b"--------- log main\nmentions /system/lib64/libexample.so")
        self.assertEqual(summarize(report, PROCESS, MODULE),
                         dict(threads=2, map_rows=3, module_maps=0, fault_frames=0, other_threads=0, other_frames=0))

    def test_partial_maps_and_conflicting_or_damaged_threads_fail(self):
        for raw in (RAW, REPORT.replace(b"3 entries", b"4 entries"), REPORT.replace(b"r-- 0", b"bad 0"),
                    REPORT.replace(b"tid: 12", b"tid: 11"), REPORT.replace(b"pid: 11, tid: 12", b"pid: 13, tid: 12"),
                    REPORT.replace(b"worker  >>> sample.reader", b"worker  >>> sample.other"),
                    REPORT.replace(b"#02 pc", b"#03 pc"), REPORT.replace(b"--- " * 15, b"--- " * 14)):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                summarize(raw, PROCESS, MODULE)

    def test_cli_rejects_batch_with_missing_map_without_partial_json(self):
        with TemporaryDirectory() as tmp:
            good, bad = Path(tmp) / "complete", Path(tmp) / "short"
            good.write_bytes(REPORT)
            bad.write_bytes(RAW)
            result = subprocess.run(
                [sys.executable, "-B", str(Path(__file__).with_name("check_tombstone_module.py")),
                 "--process", PROCESS, "--module", MODULE, good, bad], capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("UNVERIFIED: input 2: missing memory map table", result.stderr)
