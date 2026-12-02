import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_archive_parser_calls import FAILURE, NO_ACTION
from verify_reader_update_log_metadata import verify


class LogMetadataTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "run"
        self.pair = self.out.parent / "reader_thread_capture_20261203_000001"
        self.out.mkdir()
        self.pair.mkdir()
        ident = {"uid": 12345, "start_ticks": 123}
        trial = dict(pid=230, after_pid=230, home_restored=True, identity=ident, after_identity=ident,
                     update_capture=self.pair.name, marker_begin="start", marker_end="finish",
                     idle_begin="2.000000", idle_end="5.000000")
        (self.out / "trial.json").write_text(json.dumps(trial))
        window = dict(pid="230", after_pid="230", begin="6.000000", end="9.000000")
        (self.pair / "window.json").write_text(json.dumps(window))
        self.notice = f"8.000000 230 230 W UpdateHelper: {FAILURE}\n"
        (self.pair / "main.log").write_text(self.notice)
        (self.out / "main.log").write_text("1.000000 9 9 I ReaderDiagWindow: start\n" + self.notice
                                           + "15.000000 9 9 I ReaderDiagWindow: finish\n")
        candidate = "/sdcard/Android/data/com.dragon.read/files/update/update.apk.part"
        (self.out / "system.log").write_text(f"7.200000 230 456 W PackageParser: {NO_ACTION}{candidate}"
                                             " Binary XML file line #840\n")
        (self.out / "err").touch()
        self.rows = [f"{t}.000000 {t}.100000 1 88 12345 600 {size} {t}\n"
                     for t, size in [(1, 100), (3, 100), (4, 100), (7, 100), (10, 100), (12, 105)]]

    def check(self):
        (self.out / "metadata").write_text("".join(self.rows))
        return verify(self.out)

    def test_window_and_growth_bounds(self):
        result = self.check()
        self.assertEqual(result["growth_interval_after_notice_us"], [1999999, 4100001])
        self.assertEqual(result["next_sampled_growth_bytes"], 5)
        self.assertEqual(result["last_parse_to_notice_us"], 800000)

    def test_shifted_notice(self):
        (self.pair / "main.log").write_text(self.notice.replace("8.000000", "8.000001"))
        with self.assertRaisesRegex(ValueError, "paired captures"):
            self.check()

    def test_inode_rotation(self):
        self.rows[-1] = self.rows[-1].replace(" 88 ", " 89 ")
        with self.assertRaisesRegex(ValueError, "file changed"):
            self.check()

    def test_growth_across_notice(self):
        self.rows[-2] = self.rows[-2].replace(" 100 ", " 105 ")
        with self.assertRaisesRegex(ValueError, "overlaps notification"):
            self.check()
