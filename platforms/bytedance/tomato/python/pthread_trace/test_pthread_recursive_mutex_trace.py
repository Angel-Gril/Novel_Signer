"""Regression cases for the recorded Android 15 x86_64 pthread trace."""

import os
import re
import unittest
from collections import Counter
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

import analyze_pthread_mutex_schedule as schedule
import compare_pthread_mutex_strace as comparison
from validate_pthread_recursive_mutex_trace import DEFAULT_LOG, analyze_log, validate, validate_log


def capture_path(default):
    directory = os.environ.get("PTHREAD_TRACE_DIR")
    if directory:
        return Path(directory) / default.name
    if not default.is_file():
        raise unittest.SkipTest(f"set PTHREAD_TRACE_DIR to run against {default.name}")
    return default


class TraceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.log = capture_path(DEFAULT_LOG).read_text(encoding="utf-8")
        cls.lines = cls.log.splitlines()
        begin = next(line for line in cls.lines if 'write(2, "mutex_begin ' in line)
        cls.address = re.search(r'mutex_begin (0x[0-9a-f]+)', begin)[1]
        target = f"futex({cls.address}, "
        cls.timed = next(line for line in cls.lines if target in line and "ETIMEDOUT" in line)
        cls.blocking = next(line for line in cls.lines if target in line and ", NULL," in line)
        cls.release = next(line for line in cls.lines if 'write(2, "mutex_release level=1' in line)
        cls.wake = next(line for line in cls.lines if target + "FUTEX_WAKE_PRIVATE, 1) = 1" in line)
        waiter = re.search(r"\]\s+(\d+)\s+futex", cls.blocking)[1]
        later = cls.lines[cls.lines.index(cls.blocking) + 1:]
        cls.resumed = next(line for line in later if re.search(rf"\]\s+{waiter}\s+<\.\.\. futex resumed>", line))

    def reject_change(self, old, new, reason):
        changed = self.log.replace(old, new, 1)
        self.assertNotEqual(changed, self.log)
        with self.assertRaisesRegex(ValueError, reason):
            validate(changed)

    def test_original_and_split_wake(self):
        self.assertEqual(validate(self.log), (15, 45))
        prefix, _, body = self.wake.partition("futex(")
        args = body.split(")", 1)[0]
        split = f"{prefix}futex({args} <unfinished ...>\n{prefix}<... futex resumed> ) = 1"
        self.assertEqual(validate(self.log.replace(self.wake, split, 1)), (15, 45))

    def test_stdout_matches_console(self):
        line = next(line for line in self.lines if 'write(1, "PASS ' in line)
        prefix, _, body = line.partition("write(1, ")
        data, size = body.rsplit(", ", 1)
        self.assertEqual(size, "96) = 96")
        self.reject_change(line + "\n", "", "stdout")
        for label, replacement in (
            ("different total", line.replace("trials=5", "trials=4", 1)),
            ("short write", line.removesuffix("96") + "95"),
            ("duplicate write", line + "\n" + line),
            ("wrong requested length", line.replace("96) = 96", "97) = 96")),
            ("impossible result", line.removesuffix("96") + "97"),
            ("truncated string", line.replace(data, '"PASS "...')),
            ("wrong writer", re.sub(r"\]\s+\d+\s+write", "] 999 write", line)),
            ("incomplete vector", prefix + f"writev(1, [{{iov_base={data}, iov_len=96}}], 2) = 96"),
        ):
            with self.subTest(label):
                self.reject_change(line, replacement, "stdout")
        whole = "write(1, " + body
        tail = '"' + data[2:]  # Drop the first payload byte, P.
        vector = f'[{{iov_base="P", iov_len=1}}, {{iov_base={tail}, iov_len=95}}]'
        for label, writes in (
            ("retry last byte", [whole.removesuffix("96") + "95", r'write(1, "\n", 1) = 1']),
            ("interrupted retry", [whole.removesuffix("96") + "-1 EINTR (Interrupted system call)", whole]),
            ("split write", ['write(1, "P", 1) = 1', f"write(1, {tail}, 95) = 95"]),
            ("short writev", [f"writev(1, {vector}, 2) = 95", r'write(1, "\n", 1) = 1']),
        ):
            with self.subTest(label):
                replacement = "\n".join(prefix + write for write in writes)
                self.assertEqual(validate(self.log.replace(line, replacement, 1)), (15, 45))

    def test_early_wake(self):
        lines = self.lines.copy()
        lines.remove(self.wake)
        lines.insert(lines.index(self.release), self.wake)
        with self.assertRaisesRegex(ValueError, "outside final release"):
            validate("\n".join(lines))

    def test_owner_observation_windows(self):
        # The first depth-3 trial contains the initial window and two partial unlocks.
        begin = next(i for i, line in enumerate(self.lines) if ' depth=3\\n"' in line)
        end = next(i for i in range(begin + 1, len(self.lines)) if 'write(2, "mutex_begin ' in self.lines[i])
        trial = self.lines[begin:end]
        owner = re.search(r"\]\s+(\d+)\s+write", trial[0])[1]
        owner_timeouts = [line for line in trial if f"] {owner} " in line and "ETIMEDOUT" in line]
        initial, partial, last = owner_timeouts
        cond = re.search(r"futex\((0x[0-9a-f]+),", partial)[1]
        waiter = re.search(r"\]\s+(\d+)\s+futex", next(
            line for line in trial if f"futex({self.address}, FUTEX_WAIT" in line))[1]
        reason = r"trial 6 .*observation timeout"
        for label, old, new in (
            ("initial window missing", initial + "\n", ""),
            ("partial window missing", partial + "\n", ""),
            ("wrong futex", partial, partial.replace(cond, "0x0")),
            ("wrong thread", partial, partial.replace(f"] {owner} ", f"] {waiter} ")),
            ("retry without timeout", partial, partial.replace("-1 ETIMEDOUT (Connection timed out)",
                                                              "-1 EAGAIN (Try again)")),
            ("duplicate timeout", partial, partial + "\n" + partial),
        ):
            with self.subTest(label):
                # A fabricated call by the already blocked waiter is rejected by the strace parser.
                self.reject_change(old, new, "missing syscall return" if label == "wrong thread" else reason)
        moved = self.log.replace(partial + "\n", "", 1).replace(last, partial + "\n" + last, 1)
        with self.assertRaisesRegex(ValueError, reason):
            validate(moved)
        # A retried call and a split syscall may both belong to a valid window.
        retry = partial.replace("-1 ETIMEDOUT (Connection timed out)", "-1 EAGAIN (Try again)")
        prefix, _, detail = partial.partition("futex(")
        args, _, result = detail.partition(")")
        split = prefix + "futex(" + args + " <unfinished ...>\n" + prefix + "<... futex resumed> )" + result
        self.assertEqual(validate(self.log.replace(partial, retry + "\n" + split, 1)), (15, 45))

    def test_measured_windows(self):
        timed_log = capture_path(DEFAULT_LOG.with_name(DEFAULT_LOG.stem + "_timing.log")).read_text(encoding="utf-8")
        trials, partial, durations = validate_log(timed_log, require_timings=True)
        self.assertEqual((trials, partial, len(durations)), (15, 45, 60))
        with self.assertRaisesRegex(ValueError, "missing.*timing"):
            validate_log(self.log, require_timings=True)
        first = re.search(r"wait_window level=1 start_ns=(\d+) end_ns=(\d+)", timed_log)
        self.assertEqual(timed_log.count(first[0]), 2)
        for label, end, reason in (("clock reversal", first[1], "non-monotonic"),
                                   ("before deadline", str(int(first[1]) + 1), "before its futex")):
            with self.subTest(label):
                changed = timed_log.replace(first[0], first[0].replace("end_ns=" + first[2], "end_ns=" + end))
                with self.assertRaisesRegex(ValueError, reason):
                    validate_log(changed, require_timings=True)

    def test_deadline_breakdown(self):
        log = capture_path(DEFAULT_LOG.with_name(DEFAULT_LOG.stem + "_timing.log")).read_text(encoding="utf-8")
        _, _, samples = analyze_log(log, require_timings=True)
        self.assertEqual(sum(s.duration_ns < 40_000_000 for s in samples), 13)
        shortest = min(samples, key=lambda s: s.duration_ns)
        self.assertEqual((shortest.remaining_at_start_ns, shortest.after_deadline_ns, shortest.duration_ns),
                         (28_373_200, 4_811_900, 33_185_100))

        first = re.search(r"wait_window level=1 start_ns=(\d+) end_ns=(\d+)", log)
        late = first[0].replace("start_ns=" + first[1], f"start_ns={int(first[2]) - 1}")
        _, _, revised = analyze_log(log.replace(first[0], late), require_timings=True)
        self.assertLess(revised[0].remaining_at_start_ns, 0)
        self.assertEqual(revised[0].after_deadline_ns, samples[0].after_deadline_ns)
        self.assertEqual(revised[0].duration_ns, 1)

    def test_stdout_summary_timing(self):
        original = next(line for line in self.lines if 'write(1, "PASS ' in line)
        prefix = original.split("write(1,", 1)[0]
        begins = [line for line in self.lines if 'write(2, "mutex_begin ' in line]
        parts = [f"PASS recursion_depth={depth} trials=5\n" for depth in (1, 3, 8)]
        full_output = "".join(parts)

        def write(data):
            quoted = data.replace("\n", r"\n")
            return f'{prefix}write(1, "{quoted}", {len(data)}) = {len(data)}'

        def flush_before(record, early, remaining):
            changed = self.log.replace(original, write(remaining), 1)
            return changed.replace(record, write(early) + "\n" + record, 1)

        # In this capture the join futex returns before strace prints the exit notice.
        exits = [line for line in self.lines if line.endswith("+++ exited with 0 +++")]
        fifth_tid = re.search(r"\]\s+(\d+)\s+\+\+\+", exits[4])[1]
        fifth_join = next(line for line in self.lines if f", FUTEX_WAIT, {fifth_tid}, NULL) = 0" in line)

        for label, begin, size in (
            ("only four trials finished", begins[4], len(parts[0])),
            ("last join still ahead", fifth_join, len(parts[0])),
            ("one byte of next summary", begins[5], len(parts[0]) + 1),
            ("all bytes before last trial", begins[14], len(full_output)),
        ):
            with self.subTest(label):
                with self.assertRaisesRegex(ValueError, "stdout.*before.*depth"):
                    validate(flush_before(begin, full_output[:size], full_output[size:]))

        for label, begin, size in (
            ("first group just finished", begins[5], len(parts[0])),
            ("join returned before exit notice", exits[4], len(parts[0])),
            ("delayed partial first summary", begins[7], 7),
            ("flush two completed groups", begins[10], len(parts[0] + parts[1])),
        ):
            with self.subTest(label):
                self.assertEqual(validate(flush_before(begin, full_output[:size], full_output[size:])), (15, 45))

    def test_corrupted_trace(self):
        cases = (
            ("wrong lock", self.wake, self.wake.replace(self.address, "0x0"), "owner did not wake"),
            ("missing return", self.resumed + "\n", "", "missing syscall return"),
            ("no waiter woken", self.wake, self.wake.rsplit("=", 1)[0] + "= 0", "owner did not wake"),
            ("missing end", "guest_trace_end", "", "trace end"),
            ("bad exit", "guest_fixture_status=0", "guest_fixture_status=1", "guest status"),
            ("wrong syscall", self.resumed, self.resumed.replace("futex resumed", "write resumed"), "syscall mismatch"),
            ("wrong owner", self.release, re.sub(r"\] \d+", "] 999", self.release), "release marker or owner"),
        )
        for label, old, new, reason in cases:
            with self.subTest(label):
                self.reject_change(old, new, reason)

    def test_wait_operands(self):
        for label, line in (("timed", self.timed), ("blocking", self.blocking)):
            with self.subTest(label):
                changed = re.sub(r"(FUTEX_WAIT_BITSET_PRIVATE, )\d+", r"\g<1>0", line)
                self.reject_change(line, changed, rf"trial 1 .*{label} wait value")

        # Both waits agree on a valid depth-3 word, but this trial is depth 1.
        changed = self.log
        for line in (self.timed, self.blocking):
            changed = changed.replace(line, line.replace(", 16386,", ", 16394,"), 1)
        with self.assertRaisesRegex(ValueError, "trial 1 .*timed wait value"):
            validate(changed)

    def test_thread_exit_is_terminal(self):
        exits = [line for line in self.lines if line.endswith("+++ exited with 0 +++")]
        for role, line in (("waiter", exits[0]), ("fixture", exits[-1])):
            prefix, _, _ = line.partition("+++")
            for label, replacement in (
                ("duplicate exit", line + "\n" + line),
                ("call after exit", line + "\n" + prefix + 'write(2, "x", 1) = 1'),
                ("failed exit", line.replace("with 0", "with 1") + "\n" + line),
                ("signal death", prefix + "+++ killed by SIGABRT +++\n" + line),
            ):
                with self.subTest(role=role, case=label):
                    self.reject_change(line, replacement, rf"{role} exit")

    def test_waiter_lifetime_across_trials(self):
        # A stray call by the previous waiter is invalid in a two-thread fixture.
        next_begin = [line for line in self.lines if 'write(2, "mutex_begin ' in line][1]
        stray_call = self.timed.split("futex(", 1)[0] + 'write(2, "x", 1) = 1'
        self.reject_change(next_begin, next_begin + "\n" + stray_call,
                           "trial 2 .*outside the trial's two threads")

        # A new waiter can legitimately have the same numeric TID in the next trial.
        exits = [re.search(r"\]\s+(\d+)\s+\+\+\+", line)
                 for line in self.lines if line.endswith("+++ exited with 0 +++")]
        first, second = exits[0][1], exits[1][1]
        changed = re.sub(rf"(\]\s+){second}(?=\s+)", rf"\g<1>{first}", self.log)
        # pthread_join may also wait on the kernel's clear_child_tid word.
        changed = changed.replace(f", FUTEX_WAIT, {second}, NULL)", f", FUTEX_WAIT, {first}, NULL)")
        self.assertNotEqual(changed, self.log)
        self.assertEqual(validate(changed), (15, 45))


class SchedulerTests(unittest.TestCase):
    def test_recorded_post_exit_times(self):
        stop_windows = []
        resume_windows = []
        rows = schedule.analyze_windows(capture_path(schedule.DEFAULT_LOG).read_text(encoding="utf-8"),
                                        stop_windows=stop_windows, resume_windows=resume_windows)
        self.assertEqual(len(rows), 60)
        for trial, depth, level, intervals, _, times, stops in rows:
            with self.subTest(trial=trial, depth=depth, level=level):
                self.assertEqual(times.total(), intervals[3])
                self.assertEqual(stops, 2)
        worst = max(rows, key=lambda row: sum(row[3]))
        self.assertEqual(worst[:3], (14, 8, 4))
        self.assertEqual(worst[5]["trace_stopped"], 4_335_000)
        self.assertEqual(worst[5]["runnable"], 408_000)
        with redirect_stdout(StringIO()) as output:
            schedule.report_longer_second(stop_windows, "historical")
        self.assertEqual(output.getvalue().splitlines(), [
            "longer_second historical trial=6 depth=3 level=1 first_ns=966000 second_ns=1141000 second_minus_first_ns=175000",
            "longer_second historical trial=12 depth=8 level=1 first_ns=1398000 second_ns=2608000 second_minus_first_ns=1210000",
            "stop_order_by_depth historical depth=1 windows=5 two_stop_windows=5 second_longer=0",
            "stop_order_by_depth historical depth=3 windows=15 two_stop_windows=15 second_longer=1",
            "stop_order_by_depth historical depth=8 windows=40 two_stop_windows=40 second_longer=1",
        ])
        with redirect_stdout(StringIO()) as output:
            schedule.report_resume_cpus(resume_windows, "historical")
        self.assertEqual(output.getvalue().splitlines(), [
            "resume_cpus historical windows=60 two_stop_windows=60",
            "resume_cpus historical location=both_same_cpu first_longer=56 second_longer=2 equal=0",
            "resume_cpus historical location=any_cross_cpu first_longer=2 second_longer=0 equal=0",
        ])

    def test_stop_order_depth_denominators(self):
        windows = [("sample", 1, 1, 1, []), ("sample", 2, 3, 3, [10, 10]),
                   ("sample", 2, 3, 2, [30, 20]), ("sample", 2, 3, 1, [10, 20, 30])]
        with redirect_stdout(StringIO()) as output:
            schedule.report_longer_second(windows, "sample")
        self.assertEqual(output.getvalue().splitlines(), [
            "stop_order_by_depth sample depth=1 windows=1 two_stop_windows=0 second_longer=0",
            "stop_order_by_depth sample depth=3 windows=3 two_stop_windows=2 second_longer=0",
        ])

    def test_post_exit_transitions(self):
        event = schedule.Event
        finish = event(61, 0, 10, "sys_exit", "NR 202 = -110")
        stop = event(61, 0, 20, "sched_switch", "prev_pid=61 prev_state=t ==> next_pid=59 ")
        wake = event(59, 0, 60, "sched_wakeup", "comm=mutex_test pid=61 target_cpu=000")
        resume = event(0, 1, 65, "sched_switch", "prev_pid=0 prev_state=S ==> next_pid=61 ")
        for events, reason in (([stop, resume], "without a runnable interval"),
                               ([stop, wake], "not running at sample time")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                schedule.post_exit_times(events, 61, finish, 100)
        preempt = event(61, 1, 70, "sched_switch", "prev_pid=61 prev_state=R+ ==> next_pid=59 ")
        rerun = event(0, 0, 87, "sched_switch", "prev_pid=0 prev_state=R ==> next_pid=61 ")
        trace_stops = []
        times, stops = schedule.post_exit_times([stop, wake, resume, preempt, rerun], 61, finish, 100,
                                                trace_stops=trace_stops)
        self.assertEqual(times, {"on_cpu": 28, "trace_stopped": 40, "runnable": 22})
        self.assertEqual(stops, 1)
        self.assertEqual(trace_stops, [schedule.TraceStop(duration_ns=40, stop_cpu=0, resume_cpu=1)])

    def test_resume_cpu_coverage(self):
        same_cpu = schedule.TraceStop(0, 0, 0)
        cross_cpu = schedule.TraceStop(0, 0, 1)
        windows = [[], [same_cpu], [same_cpu, cross_cpu], [same_cpu] * 3]
        with redirect_stdout(StringIO()) as output:
            schedule.report_resume_cpus(windows, "sample")
        self.assertEqual(output.getvalue().splitlines(), [
            "resume_cpus sample windows=4 two_stop_windows=1",
            "resume_cpus sample location=both_same_cpu first_longer=0 second_longer=0 equal=0",
            "resume_cpus sample location=any_cross_cpu first_longer=0 second_longer=0 equal=1",
        ])


class ComparisonTests(unittest.TestCase):
    def test_recorded_comparison(self):
        with redirect_stdout(StringIO()) as output:
            comparison.compare(capture_path(comparison.DEFAULT_LOG).read_bytes(), list_longer_second=True, resume_cpus=True)
        lines = output.getvalue().splitlines()
        self.assertEqual([line for line in lines if line.startswith("resume_cpus ")], [
            "resume_cpus pooled strace=on windows=120 two_stop_windows=120",
            "resume_cpus pooled strace=on location=both_same_cpu first_longer=112 second_longer=5 equal=0",
            "resume_cpus pooled strace=on location=any_cross_cpu first_longer=3 second_longer=0 equal=0",
        ])
        self.assertIn("on_minus_off total_ms=395.423 mean_per_window_ms=3.295193", lines)
        self.assertIn("pooled strace=on median_excluding_trace_stopped_ms=1.012200", lines)
        self.assertIn("pooled strace=off median_excluding_trace_stopped_ms=0.077800", lines)
        self.assertCountEqual([line for line in lines if line.startswith("state=")], [
            "state=trace_stopped off_ms=0.000 on_ms=268.700 delta_ms=268.700 share_of_total_delta=67.95%",
            "state=runnable off_ms=0.000 on_ms=43.425 delta_ms=43.425 share_of_total_delta=10.98%",
            "state=on_cpu off_ms=11.712 on_ms=95.010 delta_ms=83.298 share_of_total_delta=21.07%",
            "state=other_blocked off_ms=0.000 on_ms=0.000 delta_ms=0.000 share_of_total_delta=0.00%",
        ])
        self.assertIn("off_run=1 on_run=2 pairs=60 on_slower=60 min_on_minus_off_ms=1.962000 max_on_minus_off_ms=9.351100", lines)
        self.assertIn("off_run=4 on_run=3 pairs=60 on_slower=60 min_on_minus_off_ms=1.822300 max_on_minus_off_ms=8.502000", lines)
        self.assertIn("pooled pairs=120 median_paired_delta_ms=3.024050", lines)
        self.assertIn(
            "pooled strace=on windows=120 two_stop_windows=120 first_longer=115 second_longer=5 equal=0"
            " first_median_ms=1.290500 second_median_ms=0.645000 median_first_minus_second_ms=0.616500"
            " first_total_ms=178.449 second_total_ms=90.251", lines)
        expected = [
            (2, 12, 2, 1229000, 1338000),
            (3, 12, 7, 820000, 1103000),
            (3, 12, 5, 624000, 651000),
            (3, 14, 3, 1225000, 1493000),
            (3, 15, 3, 1481000, 1741000),
        ]
        self.assertEqual([line for line in lines if line.startswith("longer_second ")], [
            f"longer_second run={run} trial={trial} depth=8 level={level}"
            f" first_ns={first} second_ns={second} second_minus_first_ns={second-first}"
            for run, trial, level, first, second in expected
        ])
        self.assertEqual([line for line in lines if line.startswith("stop_order_by_depth ")], [
            "stop_order_by_depth pooled strace=on depth=1 windows=10 two_stop_windows=10 second_longer=0",
            "stop_order_by_depth pooled strace=on depth=3 windows=30 two_stop_windows=30 second_longer=0",
            "stop_order_by_depth pooled strace=on depth=8 windows=80 two_stop_windows=80 second_longer=5",
        ])
        self.assertIn("off_run=1 on_run=2 median_paired_delta_ms=3.055600", lines)
        self.assertIn("off_run=4 on_run=3 median_paired_delta_ms=2.873000", lines)
        self.assertCountEqual([line for line in lines if line.startswith("peak ")], [
            "peak off_run=1 on_run=2 trial=11 depth=8 level=6 delta_ms=9.351100"
            " off_stop_ns=[] on_stop_ns=[4913000, 2257000] trace_stopped_delta_ms=7.170000 share_of_pair_delta=76.68%",
            "peak off_run=4 on_run=3 trial=14 depth=8 level=6 delta_ms=8.502000"
            " off_stop_ns=[] on_stop_ns=[2995000, 1756000] trace_stopped_delta_ms=4.751000 share_of_pair_delta=55.88%",
        ])
        for depth, windows, delta in ((1, 10, "2.420850"), (3, 30, "3.255900"), (8, 80, "3.020500")):
            with self.subTest(depth=depth):
                matching = [line for line in lines if line.startswith(f"initial_depth={depth} windows_per_mode={windows} ")]
                self.assertEqual(len(matching), 1)
                self.assertTrue(matching[0].endswith(f" difference_of_medians_ms={delta}"), matching[0])

    def test_pair_requires_same_trial_and_level(self):
        off = {(6, 2): 100, (6, 1): 200}
        for different_key in ((7, 1), (6, 3)):
            on = {(6, 2): 300, different_key: 400}
            with self.subTest(key=different_key), self.assertRaisesRegex(ValueError, "trial or lock level"):
                comparison.report_window_differences({1: off, 2: on, 3: on, 4: off})

    def test_two_stop_coverage(self):
        with redirect_stdout(StringIO()) as output:
            comparison.report_two_stops("mixed", [[], [90], [30, 30], [1, 2, 3]])
            comparison.report_two_stops("none", [[], [90]])
        self.assertEqual(output.getvalue().splitlines(), [
            "mixed windows=4 two_stop_windows=1 first_longer=0 second_longer=0 equal=1"
            " first_median_ms=0.000030 second_median_ms=0.000030 median_first_minus_second_ms=0.000000"
            " first_total_ms=0.000 second_total_ms=0.000",
            "none windows=2 two_stop_windows=0",
        ])

    def test_tied_zero_pair_deltas(self):
        intervals = {(6, 2): 100, (6, 1): 200}
        runs = {i: intervals for i in (1, 2, 3, 4)}
        off = {key: (ns, [10]) for key, ns in intervals.items()}
        on = {key: (ns, [30, 20]) for key, ns in intervals.items()}
        with redirect_stdout(StringIO()) as output:
            comparison.report_window_differences(runs, window_details={1: off, 2: on, 3: on, 4: off})
        peaks = [line for line in output.getvalue().splitlines() if line.startswith("peak ")]
        self.assertEqual(len(peaks), 4)
        for line in peaks:
            self.assertTrue(line.endswith("trace_stopped_delta_ms=0.000040 share_of_pair_delta=n/a"), line)

    def test_equal_totals_with_different_states(self):
        with redirect_stdout(StringIO()) as output:
            comparison.report_state_differences(Counter(on_cpu=2_000_000), Counter(runnable=2_000_000), 2)
        lines = output.getvalue().splitlines()
        self.assertIn("on_minus_off total_ms=0.000 mean_per_window_ms=0.000000", lines)
        self.assertEqual(sum(line.endswith("share_of_total_delta=n/a") for line in lines), 4)
        self.assertIn("state=on_cpu off_ms=2.000 on_ms=0.000 delta_ms=-2.000 share_of_total_delta=n/a", lines)

    def test_negative_total_with_opposing_state_deltas(self):
        off = Counter(on_cpu=6_000_000)
        on = Counter(on_cpu=3_000_000, runnable=1_000_000)
        with redirect_stdout(StringIO()) as output:
            comparison.report_state_differences(off, on, 2)
        lines = output.getvalue().splitlines()
        self.assertIn("on_minus_off total_ms=-2.000 mean_per_window_ms=-1.000000", lines)
        self.assertIn("state=runnable off_ms=0.000 on_ms=1.000 delta_ms=1.000 share_of_total_delta=-50.00%", lines)
        self.assertIn("state=on_cpu off_ms=6.000 on_ms=3.000 delta_ms=-3.000 share_of_total_delta=150.00%", lines)


if __name__ == "__main__":
    unittest.main()
