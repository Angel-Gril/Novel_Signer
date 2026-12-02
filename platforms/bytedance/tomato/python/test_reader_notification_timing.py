import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from verify_reader_notification_timing import FAILURE, PACKAGE, PROGRESS, summarize


class NotificationTimingTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        marker = "ReaderUpdate_" + "a" * 32
        identity = {"pid": 42, "uid": 10000, "start_ticks": 100}
        self.trial = {"identity_before": identity, "identity_after": identity.copy(), "marker": marker,
                      "event_schema": "2750 notification_enqueue (uid|1|5),(pid|1|5),(pkg|3),(id|1|5),"}
        self.write_trial()
        self.begin = f"1.000000 20 20 I EnqueueControl: {marker}_begin\n"
        self.end = f"5.000000 20 20 I EnqueueControl: {marker}_end\n"
        self.progress = f"2.001000 9 19 I notification_enqueue: [10000,42,{PACKAGE},{PROGRESS},NULL,0,Notification(channel=update_channel_01 ),0]\n"
        self.write("notice.log", self.begin + self.progress + self.end)
        self.write("parser.log", self.begin + "3.750000 42 55 W PackageParser: No actions in intent filter at "
                   f"/sdcard/Android/data/{PACKAGE}/files/update/update.apk.part Binary XML file line #840\n" + self.end)
        self.write("path.txt", "ready\nfirst 3.000000 3.000010\ncandidate 120\nabsent 3.997777 3.999111\n")
        for num, created, field in [(PROGRESS, 2000, "android.progressMax=Integer (100)"),
                                    (FAILURE, 4000, "android.text=String (下载更新失败)")]:
            self.write(f"notice_{num}.txt", f"NotificationRecord(x pkg={PACKAGE} user=UserHandle{{0}} id={num} "
                       f"tag=null key=0|{PACKAGE}|{num}|null|10000: Notification(channel=update_channel_01 ))\n"
                       f"uid=10000 userId=0\nopPkg={PACKAGE}\n{field}\nmCreationTimeMs={created}\n")

    def write(self, name, text):
        (self.folder / name).write_text(text, encoding="utf8")

    def write_trial(self):
        self.write("trial.json", json.dumps(self.trial))

    def test_missing_failure_event_and_time_precision(self):
        result = summarize(self.folder)
        self.assertEqual(result["progress_enqueues_from_reader"], 1)
        self.assertEqual(result["failure_enqueue_pids_observed"], [])
        self.assertEqual(result["failure_creation_minus_path_loss_us"], [888, 3223])
        self.assertEqual(result["failure_creation_minus_last_parse_us"], [249999, 251000])

    def test_observed_failure_from_another_process_in_same_uid(self):
        failure = self.progress.replace(str(PROGRESS), str(FAILURE)).replace("2.001000", "4.000500")
        self.write("notice.log", self.begin + self.progress + failure.replace(",42,", ",43,") + self.end)
        self.assertEqual(summarize(self.folder)["failure_enqueue_pids_observed"], [43])

    def test_wrong_writer_publisher_or_channel(self):
        for old, new in [(" 9 19 ", " 42 19 "), (",42,", ",43,"), ("10000,", "10001,"),
                         ("channel=update_channel_01", "channel=unrelated")]:
            with self.subTest(change=new), self.assertRaises(ValueError):
                self.write("notice.log", self.begin + self.progress.replace(old, new) + self.end)
                summarize(self.folder)

    def test_pid_reuse_and_missing_end_marker(self):
        self.trial["identity_after"]["start_ticks"] += 1
        self.write_trial()
        with self.assertRaisesRegex(ValueError, "process changed"):
            summarize(self.folder)
        self.trial["identity_after"] = self.trial["identity_before"]
        self.write_trial()
        self.write("notice.log", self.begin + self.progress)
        with self.assertRaisesRegex(ValueError, "markers"):
            summarize(self.folder)
