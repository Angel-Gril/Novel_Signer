import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_archive_parser_calls import DUPLICATE, NO_ACTION, QUERIES
from verify_reader_candidate_calls import CERTIFICATES, CONTROL, MARKERS, PACKAGE, verify


class CandidateCallTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        self.result = folder / "result.txt"
        self.main = folder / "main.log"
        self.system = folder / "system.log"
        archives = [{"version": version, "android_archive": [cert], "reader_archive": [cert],
                     "reader_comparison": version == "7.2.5.32"} for version, cert in CERTIFICATES.items()]
        archives[1]["diagnostic_package"] = PACKAGE
        installed = [CERTIFICATES["7.2.5.32"]]
        self.data = {"application": CONTROL, "query_package": PACKAGE, "archives": archives,
                     "pid": 130010, "marked_tid": 130015, "before": None, "after": installed,
                     "android_installed": installed}
        self.main.write_text("".join(f"{t}.000000 130010 64479 I ReaderQueryControl: {msg}\n"
                                     for t, msg in zip((10, 12, 13, 15), MARKERS)))
        path = "/sdcard/Android/data/local.reader.certprobe/files/candidate.apk"
        warnings = [DUPLICATE, f"{QUERIES}{path} Binary XML file line #69",
                    f"{NO_ACTION}{path} Binary XML file line #840"]
        self.rows = [f"{t}.{i:06} 130010 64479 W PackageParser: {msg}\n"
                     for t in (11, 14) for i, msg in enumerate(warnings)]

    def check(self, rows):
        self.result.write_text("INSTRUMENTATION_RESULT: result=" + json.dumps(self.data)
                               + "\nINSTRUMENTATION_CODE: -1\n")
        self.system.write_text("".join(rows))
        return verify(self.result)

    def test_complete_pair(self):
        self.assertEqual(self.check(self.rows), {"compare_us": 2000000, "package_us": 2000000})

    def test_unattributable_warning(self):
        for old, new in [("64479", "64480"), ("130010", "130011"), ("candidate.apk", "other.apk"),
                         ("11.000002", "12.000000"), ("/sdcard", "/storage/emulated/0")]:
            rows = self.rows.copy()
            rows[2] = rows[2].replace(old, new)
            with self.subTest(new=new), self.assertRaisesRegex(ValueError, "during compare"):
                self.check(rows)

    def test_incomplete_markers(self):
        self.main.write_text("\n".join(self.main.read_text().splitlines()[1:]))
        with self.assertRaisesRegex(ValueError, "markers"):
            self.check(self.rows)

    def test_inconsistent_package_result(self):
        self.data["archives"][1]["diagnostic_package"] = None
        with self.assertRaisesRegex(ValueError, "call result"):
            self.check(self.rows)
