import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_archive_parser_calls import DUPLICATE, NO_ACTION, QUERIES
from verify_reader_completion_parses import verify


class CompletionParsesTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.log = Path(temp.name) / "parses.log"
        self.receipt = self.log.with_name("result.txt")
        call = {"query_package": "com.dragon.read", "candidate_version": "7.4.7.32",
                "direct_window": {"begin_ms": 10000, "end_ms": 10100,
                                  "elapsed_ns": 100000000, "tid": 70100}}
        data = {"source": "update.apk.part", "target": "update.apk", "pid": 70000,
                "context": "local.reader.certprobe", "completion": call}
        self.receipt.write_text("INSTRUMENTATION_RESULT: result=" + json.dumps(data)
                                + "\nINSTRUMENTATION_CODE: -1\n")
        path = "/sdcard/Android/data/local.reader.certprobe/files/update/update.apk.part"
        messages = [DUPLICATE, QUERIES + path + " Binary XML file line #69",
                    NO_ACTION + path + " Binary XML file line #840"]
        self.lines = [f"10.01{i}000 70000 4564 W PackageParser: {msg}" for i, msg in enumerate(messages)]

    def check(self, lines):
        self.log.write_text("\n".join(lines))
        return verify(self.receipt, self.log)

    def test_repeated_complete_sequence(self):
        later = [s.replace("10.01", "10.05") for s in self.lines]
        self.assertEqual(self.check(self.lines + later)["during"], {"complete_groups": 2, "unmatched_rows": 0})

    def test_boundaries_and_setup_excluded(self):
        setup = [s.replace("10.01", "9.90") for s in self.lines]
        result = self.check(setup + [self.lines[0].replace("10.010000", "10.000999"),
                                     self.lines[1], self.lines[2].replace("10.012000", "10.100000")])
        self.assertEqual(result["before"]["complete_groups"], 1)
        self.assertEqual(result["boundary_rows"], 2)
        self.assertEqual(result["during"], {"complete_groups": 0, "unmatched_rows": 1})

    def test_wrong_thread_path_and_missing_line(self):
        for bad in [self.lines[1].replace("4564", "4563"), self.lines[1].replace("part", "other"), None]:
            with self.subTest(bad=bad):
                lines = [self.lines[0]] + ([bad] if bad else []) + [self.lines[2]]
                self.assertEqual(self.check(lines)["during"]["complete_groups"], 0)
