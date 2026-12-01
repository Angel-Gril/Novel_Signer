from decimal import Decimal
import unittest

from verify_reader_update_completion import CANDIDATE, candidate_disappearance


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
