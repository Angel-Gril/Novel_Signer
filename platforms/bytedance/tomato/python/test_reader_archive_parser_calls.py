import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_archive_parser_calls import (
    DUPLICATE, FAILURE, destination_samples, disappearance_to_notice, pathname_checks, timed_archive_queries,
)


class MarkedDisappearanceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        (self.folder / "ready").write_text("10.000000")
        (self.folder / "done").write_text("11.000000")
        (self.folder / "observations.txt").write_text("seen 10.050000\nabsent 10.100001 10.102001\n")
        (self.folder / "app.log").write_text(f"10.103999 17 18 W UpdateHelper: {FAILURE}\n")

    def check(self, bounds=(10010000, 10400000), host=((10103, 17),)):
        return disappearance_to_notice(self.folder, marked_window=bounds, host_failures=list(host))

    def test_same_log_in_two_recordings(self):
        self.assertEqual(self.check(), {"lower_us": 1997, "upper_us": 3999})

    def test_touching_notice_bin_does_not_establish_order(self):
        (self.folder / "observations.txt").write_text("seen 10.050000\nabsent 10.100001 10.103999\n")
        self.assertLessEqual(self.check()["lower_us"], 0)

    def test_outside_window(self):
        for bounds in ((10050001, 10400000), (10010000, 10103999), (9000000, 10400000)):
            with self.subTest(bounds=bounds), self.assertRaisesRegex(ValueError, "outside confirmed"):
                self.check(bounds=bounds)

    def test_other_process_time_missing_and_duplicate_notices(self):
        for host in ([(10103, 19)], [(10104, 17)], [], [(10103, 17)] * 2):
            with self.subTest(host=host), self.assertRaisesRegex(ValueError, "notices differ"):
                self.check(host=host)

    def sample_destination(self, rows):
        (self.folder / "destination.txt").write_text("\n".join(rows))
        return destination_samples(self.folder, (10010000, 10400000))

    def test_destination_before_after_notice_and_gap_bound(self):
        result = self.sample_destination(["10.100001 10.100010 1 0", "10.103000 10.103005 0 1",
                                          "10.105000 10.105004 0 0"])
        self.assertEqual(result["destination_regular_samples"], 1)
        self.assertEqual(result["before_notice"], {"regular": True, "within_us": 1000})
        self.assertEqual(result["after_notice"], {"regular": False, "within_us": 1006})
        self.assertEqual(result["max_gap_upper_us"], 3005)

    def test_destination_check_touching_notice_is_counted_but_cannot_order_it(self):
        result = self.sample_destination(["10.100000 10.100001 1 0", "10.103995 10.103999 0 1",
                                          "10.104000 10.104010 0 0"])
        self.assertEqual(result["destination_regular_samples"], 1)
        self.assertFalse(result["before_notice"]["regular"])

    def test_destination_requires_controls_bracketing_and_ordered_samples(self):
        for rows in (["10.100000 10.100001 0 0", "10.104000 10.104001 0 0"],
                     ["10.100000 10.100001 1 0", "10.103000 10.103001 0 0"],
                     ["10.100000 10.100005 1 0", "10.100004 10.100010 0 1"]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.sample_destination(rows)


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

    def timed(self, samples):
        (self.folder / "app.log").write_text("\n".join(self.lines))
        (self.folder / "observations.txt").write_text("seen 10.060000\nabsent 10.104000 10.105999\n")
        archive = {"package": "com.dragon.read", "version": "7.4.7.32",
                   "signatures": ["c6bbd352ee9ccfbdec729ba9260d5fd8a48ca163379ff2c0d741dd2ec2bfd0d9"]}
        result = {"mode": "sample", "same_inode": True, "links_at_open": 1, "links_after": 0,
                  "bytes_after": 153523611, "path_after": None, "descriptor_after": archive,
                  "path_queries": [{"start_ms": a, "end_ms": b, "archive": dict(archive, version=version)}
                                   for a, b, version in samples]}
        capture = self.folder / "observer.txt"
        capture.write_text("ready\nopened\n" + json.dumps(result))
        return timed_archive_queries(capture, self.folder)

    def test_query_endpoints_use_whole_millisecond_bins(self):
        row, = self.timed([(10103, 10106, "7.4.7.32")])
        self.assertTrue(row["started_before_path_disappeared"] and row["finished_after_path_disappeared"])
        self.assertEqual(row["reader_groups_finished_before_start"], 1)
        self.assertEqual((row["failure_minus_query_end_lower_us"], row["failure_minus_query_end_upper_us"]),
                         (2000, 3001))
        row, = self.timed([(10104, 10105, "7.4.7.32")])
        self.assertFalse(row["started_before_path_disappeared"])
        self.assertFalse(row["finished_after_path_disappeared"])

    def test_query_wrong_identity_or_unordered_timestamps(self):
        for samples in ([(10102, 10104, "7.2.5.32")], [(10104, 10103, "7.4.7.32")],
                        [(10102, 10107, "7.4.7.32"), (10106, 10110, "7.4.7.32")]):
            with self.subTest(samples=samples), self.assertRaisesRegex(ValueError, "invalid archive query"):
                self.timed(samples)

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
