import unittest

from check_logcat_event_sequence import find_sequence


def line(tag, message, pid=101, tid=101):
    return f"11-28 01:30:00.123 {pid:5} {tid:5} I {tag:8}: {message}\n"


START = line("am_proc_start", "[0,101,12345,example.app,activity,Main]", 20, 21)
EVENTS = ("Trace=begin", "Trace=end")


class LogcatEventSequenceTests(unittest.TestCase):
    def test_requires_full_message_and_reports_source_lines(self):
        logs = ["--------- beginning of events\n", START, line("Trace", "begin"),
                line("Trace", "end-extra"), line("Other", "end"), line("Trace", "end")]
        self.assertEqual(find_sequence(logs, "example.app", 2, None, EVENTS),
                         dict(start_line=2, pid=101, tid=101, event_lines=[3, 6]))

    def test_worker_must_match_both_emitter_ids(self):
        logs = [START, line("Trace", "begin", tid=105), line("Trace", "end"),
                line("Trace", "end", pid=109, tid=105)]
        with self.assertRaisesRegex(ValueError, "1 of 2"):
            find_sequence(logs, "example.app", 1, 105, EVENTS)
        logs.append(line("Trace", "end", tid=105))
        self.assertEqual(find_sequence(logs, "example.app", 1, 105, EVENTS)["event_lines"], [2, 5])

    def test_process_death_or_pid_reuse_ends_window(self):
        for boundary in (line("am_proc_died", "[0,101,example.app,0,2]", 20, 21),
                         START, line("am_proc_start", "[0,101,12346,other.app,service,Other]", 20, 21)):
            with self.subTest(boundary=boundary):
                logs = [START, line("Trace", "begin"), boundary, line("Trace", "end")]
                with self.assertRaisesRegex(ValueError, "lifetime ended"):
                    find_sequence(logs, "example.app", 1, None, EVENTS)

    def test_cannot_skip_an_out_of_order_or_repeated_marker(self):
        for middle in (["end", "begin", "end"], ["begin", "begin", "end"]):
            logs = [START] + [line("Trace", value) for value in middle]
            with self.subTest(middle=middle), self.assertRaisesRegex(ValueError, "out of order"):
                find_sequence(logs, "example.app", 1, None, EVENTS)

    def test_explicit_start_selects_one_launch(self):
        logs = [START, line("Trace", "begin"), START, line("Trace", "begin"), line("Trace", "end")]
        result = find_sequence(logs, "example.app", 3, None, EVENTS)
        self.assertEqual(result["event_lines"], [4, 5])
        for process, anchor in (("other.app", 3), ("example.app", 2), ("example.app", 10)):
            with self.subTest(process=process, anchor=anchor), self.assertRaises(ValueError):
                find_sequence(logs, process, anchor, None, EVENTS)

    def test_incomplete_capture_cannot_prove_last_event(self):
        with self.assertRaisesRegex(ValueError, "1 of 2"):
            find_sequence([START, line("Trace", "begin")], "example.app", 1, None, EVENTS)

    def test_timestamps_are_verbatim_and_follow_only_selected_events(self):
        start = START.replace("11-28 01:30:00.123", "12-31 23:59:59.999")
        first = line("Trace", "begin").replace("11-28 01:30:00.123", "01-01 00:00:00.000001")
        last = line("Trace", "end").replace("11-28 01:30:00.123", "01-01 00:00:00.001")
        logs = [start, line("Trace", "begin", tid=102), first, last]
        result = find_sequence(logs, "example.app", 1, None, EVENTS, timestamps=True)
        self.assertEqual(result["start_timestamp"], "12-31 23:59:59.999")
        self.assertEqual(result["event_lines"], [3, 4])
        self.assertEqual(result["event_timestamps"], ["01-01 00:00:00.000001", "01-01 00:00:00.001"])


if __name__ == "__main__":
    unittest.main()
