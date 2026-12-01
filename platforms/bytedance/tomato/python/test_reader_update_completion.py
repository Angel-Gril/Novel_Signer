from decimal import Decimal
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from verify_reader_update_completion import (
    CANDIDATE, candidate_disappearance, device_window, failure_notification_click, held_candidate,
    progress_after_timeout, progress_samples, transfer_identity, update_timeout,
)


class NotificationProgressTests(unittest.TestCase):
    key = "0|com.dragon.read|2131832596|null|10001"

    def check(self, rows, *, prefix="", extra_record="", **changes):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for index, (updated, percent) in enumerate(rows):
                fields = {"key": self.key, "created": 1000, "limit": 100, "indeterminate": "false", **changes}
                raw = ("NotificationRecord(x key={key}: Notification(channel=update_channel_01 ))\n"
                       "mCreationTimeMs={created}\nandroid.progressMax=Integer ({limit})\n"
                       "android.progressIndeterminate=Boolean ({indeterminate})\n").format(**fields)
                raw += f"mUpdateTimeMs={updated}\nandroid.progress=Integer ({percent})\n"
                (folder / f"{index:05d}.txt").write_text(prefix + raw + extra_record, encoding="utf8")
            return progress_samples(folder, self.key, 1000, 2000)

    def test_repeated_observations_and_decreasing_progress(self):
        result = self.check([(1000, 0), (1500, 95), (1500, 95), (1800, 92)])
        self.assertEqual(result, {"snapshot_count": 4, "distinct_updates_observed": 3, "first_percent": 0,
                         "last_percent": 92, "highest_percent": 95, "ms_from_last_observed_update_to_failure": 200})

    def test_wrong_notification_instance_or_scale(self):
        for changes in ({"key": self.key + "2"}, {"created": 700}, {"limit": 1000}, {"indeterminate": "true"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.check([(1200, 20)], **changes)

    def test_missing_or_inconsistent_updates(self):
        for rows in ([], [(1200, 5), (1200, 6)], [(1600, 5), (1300, 6)], [(2001, 50)], [(1500, 101)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.check(rows)

    def test_indented_notification_headers(self):
        self.assertEqual(self.check([(1200, 20)], prefix="  ")["last_percent"], 20)
        with self.assertRaisesRegex(ValueError, "sequence or key"):
            self.check([(1200, 20)], extra_record="  NotificationRecord(foreign)\n")


class FailureClickTests(unittest.TestCase):
    key = "0|com.dragon.read|2131832594|null|10001"

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.header = "contentIntent=PendingIntent{12: PendingIntentRecord{34 com.dragon.read startActivity}}"
        self.pending = "    #1: PendingIntentRecord{34 com.dragon.read startActivity}\n      requestIntent=\n"
        self.data = {"text": "下载更新失败", "pending_before": self.pending,
                     "pending_after": self.pending + "      sent=true canceled=false",
                     "activity_before": "Reader", "activity_after": "Reader", "reader_warning_after_tap": True,
                     "keys_after_tap": []}
        self.log = f" 20.001 42 44 I notification_clicked: [{self.key},10001,10001,100,0,5]"

    def check(self, events):
        (self.folder / "notification_click.json").write_text(json.dumps(self.data))
        (self.folder / "notification_click.log").write_text(events)
        return failure_notification_click(self.folder, [self.header], self.key, 10000)

    def test_bound_click_and_observed_page(self):
        self.assertEqual(self.check(self.log), {"ms_after_post": 10001, "request_intent_empty": True,
                         "notification_dismissed": True, "same_foreground_activity": True, "reader_warning_visible": True})

    def test_stale_duplicate_and_foreign_click(self):
        for log in (self.log.replace("20.001", "9.999"), self.log + "\n" + self.log,
                    self.log.replace("2131832594", "2131832596")):
            with self.subTest(log=log), self.assertRaisesRegex(ValueError, "system click event"):
                self.check(log)

    def test_unsent_and_substituted_intent(self):
        after = self.data["pending_after"]
        for record in (self.pending, after.replace("Record{34", "Record{42"),
                       after.replace("requestIntent=", "requestIntent=cmp=other")):
            self.data["pending_after"] = record
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.check(self.log)


class TransferIdentityTests(unittest.TestCase):
    def capture(self, path_stat="pathname 3 17 1 120", absent="absent 11.200000 3 17 0 120"):
        base = "/sdcard/Android/data/com.dragon.read/files/update/update.apk.part"
        record = Mock()
        record.read_text.return_value = "\n".join([
            "downloading 10.000000 3 17 1 0", base + ".tp", "candidate 11.001000 3 17 1 120",
            base, path_stat, absent, base + " (deleted)", "2" * 64 + "  -",
        ])
        return transfer_identity(record, Decimal(9), Decimal(12),
                                 list(map(Decimal, ["10.000", "10.001", "11.000", "11.001"])))

    def test_transfer_and_timeout_precision(self):
        result = self.capture()
        self.assertTrue(result["candidate_is_held_download"])
        self.assertEqual(result["update_timeouts_between_open_and_candidate"], 2)
        self.assertFalse(result["held_digest_matches_reference_apk"])

    def test_replaced_path_and_inconsistent_descriptor(self):
        self.assertFalse(self.capture("pathname 3 18 1 120")["candidate_is_held_download"])
        for bad in ("absent 11.200000 3 18 0 120", "absent 12.020000 3 17 0 120"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.capture(absent=bad)


class DeviceWindowTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        for phase, t in (("begin", 10), ("end", 20), ("control", 30)):
            self.receipt(phase, f"run_{phase} {t}.000800 {t}.002000")

    def receipt(self, phase, text):
        (self.folder / (phase + ".receipt")).write_text(text, encoding="ascii")

    def test_millisecond_log_overlaps_device_bracket(self):
        result, observed = device_window(self.folder, "run", [(Decimal("10.000"), "UpdateWindow", "run_begin")])
        self.assertEqual(observed, ["begin"])
        self.assertEqual(result["begin"], (Decimal("10.000800"), Decimal("10.001000")))
        self.assertEqual(result["end"], (Decimal("20.000800"), Decimal("20.002001")))

    def test_unrelated_receipt(self):
        self.receipt("end", "other_end 20.000800 20.002000")
        with self.assertRaisesRegex(ValueError, "invalid device receipt"):
            device_window(self.folder, "run", [])

    def test_missing_receipt(self):
        (self.folder / "control.receipt").unlink()
        with self.assertRaises(FileNotFoundError):
            device_window(self.folder, "run", [])

    def test_reversed_clock(self):
        self.receipt("begin", "run_begin 10.002000 10.000800")
        with self.assertRaisesRegex(ValueError, "clock reversed"):
            device_window(self.folder, "run", [])

    def test_overlapping_receipts(self):
        self.receipt("begin", "run_begin 10.000000 20.000800")
        with self.assertRaisesRegex(ValueError, "overlapping"):
            device_window(self.folder, "run", [])

    def test_conflicting_or_duplicate_raw_markers(self):
        row = (Decimal("20.001"), "UpdateWindow", "run_end")
        for rows in ([(Decimal("20.003"), "UpdateWindow", "run_end")], [row, row]):
            with self.assertRaisesRegex(ValueError, "conflicts"):
                device_window(self.folder, "run", rows)

    def snapshots(self):
        for phase, t in (("begin", 10), ("end", 20), ("control", 30)):
            (self.folder / (phase + ".log")).write_text(
                f"  {t}.001 42 43 I UpdateWindow: run_{phase}\n", encoding="ascii")

    def test_independent_readbacks_narrow_receipts_without_filling_stream_gaps(self):
        self.snapshots()
        rows = [(Decimal("30.001"), "UpdateWindow", "run_control")]
        result, observed = device_window(self.folder, "run", rows, readbacks=True)
        self.assertEqual(result["begin"], (Decimal("10.001"), Decimal("10.002")))
        self.assertEqual(observed, ["control"])

    def test_readback_must_agree_with_continuous_stream(self):
        self.snapshots()
        rows = [(Decimal("10.000"), "UpdateWindow", "run_begin")]
        with self.assertRaisesRegex(ValueError, "continuous log conflicts"):
            device_window(self.folder, "run", rows, readbacks=True)

    def test_readback_and_receipt_must_identify_same_attempt(self):
        self.snapshots()
        self.receipt("begin", "run_try2_begin 10.000800 10.002000")
        with self.assertRaisesRegex(ValueError, "invalid main-buffer"):
            device_window(self.folder, "run", [], readbacks=True)
        (self.folder / "begin.log").write_text("10.001 42 43 I UpdateWindow: run_try2_begin\n")
        result, observed = device_window(self.folder, "run", [
            (Decimal("9.000"), "UpdateWindow", "run_try1_begin"),
            (Decimal("10.001"), "UpdateWindow", "run_try2_begin"),
        ], readbacks=True)
        self.assertEqual(observed, ["begin"])
        self.assertEqual(result["begin"][0], Decimal("10.001"))

    def test_required_readback_missing(self):
        self.snapshots()
        (self.folder / "end.log").unlink()
        with self.assertRaises(FileNotFoundError):
            device_window(self.folder, "run", [], readbacks=True)

    def test_required_readback_empty_duplicate_foreign_or_outside_receipt(self):
        self.snapshots()
        path = self.folder / "begin.log"
        line = path.read_text(encoding="ascii")
        for text in ("", line * 2, line.replace("run_begin", "other_begin"), line.replace("10.001", "10.003")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                path.write_text(text, encoding="ascii")
                device_window(self.folder, "run", [], readbacks=True)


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

    def test_file_watch_requires_matching_registration_and_valid_events(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            record = folder / "descriptor.txt"
            record.write_text("\n".join(["open 10.020000 7 13 1 4", self.original,
                "absent 10.030000 7 13 0 4", self.original + " (deleted)", "1" * 64 + "  -"]))
            (folder / "inode_watch.err").write_bytes(b"")
            for ino, dev, mask, row, valid in [
                ("d", "7", "ec04", "e\t" + self.original, True),
                ("d", "7", "c00", "", True),
                ("e", "7", "ec04", "", False),
                ("d", "8", "ec04", "", False),
                ("d", "7", "400", "", False),
                ("d", "7", "800", "", False),
                ("d", "7", "ec04", "o\t" + self.original, False),
                ("d", "7", "ec04", "M\t" + self.original + ".other", False),
            ]:
                with self.subTest(ino=ino, dev=dev, mask=mask, row=row):
                    info = f"inotify wd:1 ino:{ino} sdev:{dev} mask:{mask} ignored_mask:0"
                    (folder / "inode_watch.info").write_text(info)
                    (folder / "inode_events.txt").write_text(row)
                    if valid:
                        result = held_candidate(record, Decimal(10), Decimal(11), check_watch=True)
                        self.assertEqual(result["inode_watch_events"], ["e"] if row else [])
                    else:
                        with self.assertRaises(ValueError):
                            held_candidate(record, Decimal(10), Decimal(11), check_watch=True)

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
