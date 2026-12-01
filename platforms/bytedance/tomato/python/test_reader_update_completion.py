from decimal import Decimal
import json
import unittest
from unittest.mock import Mock

from verify_reader_update_completion import (
    CANDIDATE, candidate_disappearance, held_candidate, progress_after_timeout, update_timeout,
)


class HeldCandidateTests(unittest.TestCase):
    original = "/sdcard/Android/data/com.dragon.read/files/update/update.apk.part"

    def observe(self, final_stat, target):
        record = Mock()
        record.read_text.return_value = "\n".join([
            "open 10.020000 7 13 1 4", self.original, "absent 10.030000 " + final_stat,
            target, "1" * 64 + "  -",
        ])
        return held_candidate(record, Decimal("10.000"), Decimal("11.000"))

    def test_last_link_removed(self):
        result = self.observe("7 13 0 4", self.original + " (deleted)")
        self.assertEqual(result["links_after_disappearance"], 0)
        self.assertTrue(result["original_path_marked_deleted"])
        self.assertFalse(result["matches_prior_candidate"])

    def test_rename_retains_link(self):
        result = self.observe("7 13 1 4", self.original + ".other")
        self.assertEqual(result["links_after_disappearance"], 1)
        self.assertFalse(result["original_path_marked_deleted"])

    def test_changed_inode(self):
        with self.assertRaisesRegex(ValueError, "device or inode"):
            self.observe("7 14 0 4", self.original + " (deleted)")


class UpdateTimeoutTests(unittest.TestCase):
    tag = "[MNetDownloader|-12|DownloadRetryModule]"
    filename = "fanqie_update_64_v7.4.7.32_test.apk"

    def message(self, path, error=-199):
        return "net::ERR_TTNET_APP_TIMED_OUT details=" + json.dumps({
            "method": "GET", "net_error": error, "url": "https://example.invalid/" + path}) + "}'"

    def test_only_version_and_diagnostic_fields_returned(self):
        self.assertEqual(update_timeout(self.tag, self.message(self.filename + "?id=private")), {
            "component": "DownloadRetryModule", "net_error": -199, "apk_version": "7.4.7.32"})

    def test_unrelated_or_partial_diagnostics(self):
        self.assertIsNone(update_timeout(self.tag, self.message("other?next=" + self.filename)))
        self.assertIsNone(update_timeout(self.tag, self.message(self.filename, -1)))
        self.assertIsNone(update_timeout("other", self.message(self.filename)))
        self.assertIsNone(update_timeout(self.tag, "net::ERR_TTNET_APP_TIMED_OUT details={"))

    def test_progress_ends_at_disappearance_or_size_drop(self):
        for boundary in ({}, {CANDIDATE + ".tp": 1}):
            rows = [(Decimal(i), {CANDIDATE + ".tp": size}) for i, size in enumerate((4, 10, 18))]
            rows.extend([(Decimal(3), boundary), (Decimal(4), {CANDIDATE + ".tp": 100})])
            self.assertEqual(progress_after_timeout(rows, Decimal(0)),
                             {"first_bytes": 10, "last_bytes": 18, "increase_bytes": 8})
        self.assertIsNone(progress_after_timeout([(Decimal(2), {}), *rows[3:]], Decimal(1)))


class DisappearanceTests(unittest.TestCase):
    def setUp(self):
        self.rows = [(Decimal("1"), {CANDIDATE: 80}), (Decimal("2"), {}), (Decimal("3"), {})]
        self.changes = [{"file": CANDIDATE, "mask": mask} for mask in ("y", "d")]
        self.monitor = {"start_time": Decimal("0"), "end_time": Decimal("4")}

    def report(self, segments=None, parses=None, notices=()):
        return candidate_disappearance(
            [self.rows] if segments is None else segments, Decimal("0"), self.changes,
            self.monitor, parses or {}, notices)

    def test_log_order_at_millisecond_resolution(self):
        parses = {1: Decimal("0.999"), 2: Decimal("1.000")}
        stamps = ["0.999", "1.000", "1.500", "2.000", "3.000", "3.001"]
        notices = [(Decimal(t), 1, "notify", 42) for t in stamps]
        notices.append((Decimal("3.001"), 3, "notify", 42))
        result = self.report(parses=parses, notices=notices)
        self.assertEqual(result["event"], "deletion")
        self.assertEqual(result["last_observed_bytes"], 80)
        self.assertEqual(result["lower_ms_from_start_inclusive"], 1000)
        self.assertEqual(result["first_absent_scan_start_ms"], 2000)
        self.assertEqual(result["upper_ms_from_start_exclusive"], 3001)
        self.assertEqual([r["order"] for r in result["last_parser_log_order"]], ["before", "unresolved"])
        self.assertEqual([r["order"] for r in result["same_pid_notification_log_order"]],
                         ["before", "unresolved", "unresolved", "unresolved", "unresolved", "after"])

    def test_missing_or_ambiguous_delete_evidence(self):
        for masks in ([], ["y"], ["d", "y", "d"]):
            with self.subTest(masks=masks):
                self.changes = [{"file": CANDIDATE, "mask": m} for m in masks]
                self.changes.append({"file": "other", "mask": "d"})
                self.assertEqual(self.report()["event"], "disappearance")

    def test_watcher_outside_interval(self):
        self.monitor["end_time"] = Decimal("0.998")
        self.assertEqual(self.report()["event"], "disappearance")

    def test_overlapping_collectors(self):
        other = [(Decimal("1.2"), {}), (Decimal("1.3"), {})]
        self.assertEqual(self.report([self.rows, other])["upper_ms_from_start_exclusive"], 3001)
        self.assertIsNone(self.report([self.rows[:1], other]))
        self.assertIsNone(self.report([self.rows, [(Decimal("4"), {CANDIDATE: 81})]]))

    def test_no_candidate(self):
        self.assertIsNone(self.report([self.rows[1:]]))


if __name__ == "__main__":
    unittest.main()
