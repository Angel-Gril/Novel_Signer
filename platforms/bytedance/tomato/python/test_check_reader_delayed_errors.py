import unittest
import hashlib
import json
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from verify_reader_process_log import FAILURE, delayed_origin_matches, verify


class DelayedErrorTimeTests(unittest.TestCase):
    def check_stamp(self, wall_time, printed, offset="+0800"):
        instant = datetime.strptime(wall_time + offset, "%Y-%m-%d %H:%M:%S%z")
        stamp = int(instant.timestamp()) * 1_000_000 + 456_000
        message = "\u3010LogDelayed->" + printed + "\u3011sign check error"
        return delayed_origin_matches(message, offset, stamp, stamp + 999, stamp + 40_000_000)

    def test_midnight_and_noon(self):
        for hour in ("00", "12"):
            with self.subTest(hour=hour):
                self.assertTrue(self.check_stamp("2026-12-03 " + hour + ":00:00", "2026-12-03 12:00:00:456"))

    def test_negative_offset(self):
        self.assertTrue(self.check_stamp("2026-12-03 19:08:09", "2026-12-03 07:08:09:456", "-0530"))

    def test_unrelated_or_malformed_origin(self):
        for printed in ("2026-12-02 07:08:09:456", "2026-12-03 07:08:09:457",
                        "2026-12-03 19:08:09:456", "2026-02-30 07:08:09:456"):
            with self.subTest(printed=printed):
                self.assertFalse(self.check_stamp("2026-12-03 19:08:09", printed))

    def test_submillisecond_boundaries_and_message(self):
        stamp = int(datetime.fromisoformat("2026-12-03T19:08:09+08:00").timestamp()) * 1_000_000 + 456_000
        message = "\u3010LogDelayed->2026-12-03 07:08:09:456\u3011sign check error"
        for start, stop, emitted, text in (
                (stamp + 1, stamp + 1000, stamp + 3000, message),
                (stamp, stamp + 998, stamp + 3000, message),
                (stamp, stamp + 999, stamp - 1, message),
                (stamp, stamp + 999, stamp + 3000, "quoted " + message)):
            with self.subTest(start=start, stop=stop, emitted=emitted, text=text):
                self.assertFalse(delayed_origin_matches(text, "+0800", start, stop, emitted))

    def test_extended_capture(self):
        at = int(datetime.fromisoformat("2026-12-03T12:00:00+08:00").timestamp())
        path = "/sdcard/Android/data/com.dragon.read/files/update/update.apk.part"
        warning = f"{at}.100000 123 456 W PackageParser: No actions in intent filter at {path} Binary XML file line #840"
        failure = f"{at}.600000 123 123 W UpdateHelper: {FAILURE}"
        delayed = "\u3010LogDelayed->2026-12-03 12:00:00:456\u3011sign check error"
        rows = [warning, f"{at}.456000 123 456 E UpdateHelper: sign check error",
                f"{at}.456001 123 456 E Other: sign check error",
                f"{at}.456002 123 123 E UpdateHelper: sign check error",
                f"{at}.456003 123 456 W UpdateHelper: sign check error", failure,
                f"{at+30}.200000 123 789 E UpdateHelper: {delayed}",
                f"{at+30}.200001 123 789 E UpdateHelper: " + delayed.replace("12-03", "12-02"),
                f"{at+40}.200000 123 789 E UpdateHelper: {delayed}"]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            ref = root / "reference"
            ref.mkdir()
            window = dict(pid=123, after_pid=123, begin=f"{at}.000000", end=f"{at+1}.000000")
            (ref / "window.json").write_text(json.dumps(window))
            (ref / "main.log").write_text(failure, encoding="utf8")
            (ref / "system.log").write_text(warning, encoding="utf8")
            raw = "\n".join(rows).encode("utf8")
            (root / "rows").write_bytes(raw)
            (root / "err").touch()
            meta = dict(window, capture=ref.name, ticks=10, after_ticks=10, offset_before="+0800",
                        offset_after="+0800", capture_end=f"{at+31}.000000", sha256=hashlib.sha256(raw).hexdigest())
            (root / "record.json").write_text(json.dumps(meta))
            result = verify(root, ref, delayed_errors=True)
            self.assertEqual((result["exact_parser_tid_signature_errors"], result["time_matched_delayed_signature_errors"],
                              result["extra_process_log_rows"]), (1, 1, 2))
            (root / "record.json").write_text(json.dumps(dict(meta, offset_after="+0000")))
            with self.assertRaisesRegex(ValueError, "UTC offset"):
                verify(root, ref, delayed_errors=True)


if __name__ == "__main__":
    unittest.main()
