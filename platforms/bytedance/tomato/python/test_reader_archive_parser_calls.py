from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_archive_parser_calls import DUPLICATE, FAILURE, pathname_checks


class PathnameChecksTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        (self.folder / "ready").write_text("10.000000")
        (self.folder / "done").write_text("11.000000")
        path = "/sdcard/Android/data/com.dragon.read/files/update/update.apk.part"
        self.lines = [
            f"10.100000 1 10 W PackageParser: {DUPLICATE}",
            f"10.100100 1 10 W PackageParser: Unknown element under <manifest>: queries at {path} Binary XML file line #69",
            f"10.101000 1 10 W PackageParser: No actions in intent filter at {path} Binary XML file line #840",
            f"10.109000 1 11 W UpdateHelper: {FAILURE}",
        ]

    def check(self, *stats):
        (self.folder / "app.log").write_text("\n".join(self.lines))
        (self.folder / "pathname_stats.txt").write_text("\n".join(stats))
        return pathname_checks(self.folder)["warning_groups"]

    def test_brackets_use_the_entire_call_intervals(self):
        group, = self.check("10.097000 10.098000 5 7 1 50", "10.102000 10.104000 5 7 1 50")
        self.assertEqual(group["prior_stat_within_us"], 3001)
        self.assertEqual(group["next_stat_within_us"], 3001)
        self.assertTrue(group["matching_device_inode_links_size"])
        self.assertEqual(group["last_stat_at_least_us_after_group"], 999)

    def test_touching_and_overlapping_intervals_do_not_prove_order(self):
        group, = self.check("10.097000 10.100000 5 7 1 50", "10.100500 10.100900 5 7 1 50",
                            "10.101000 10.104000 5 7 1 50", "10.109000 10.110000 5 7 1 50")
        self.assertIsNone(group["prior_stat_within_us"])
        self.assertIsNone(group["next_stat_within_us"])
        self.assertIsNone(group["matching_device_inode_links_size"])

    def test_inode_replacement(self):
        group, = self.check("10.097000 10.098000 5 7 1 50", "10.102000 10.104000 5 8 1 50")
        self.assertFalse(group["matching_device_inode_links_size"])

    def test_cross_thread_warning_group(self):
        self.lines[1] = self.lines[1].replace("1 10 W", "1 11 W")
        self.assertEqual(self.check("10.102000 10.104000 5 7 1 50"), [])
