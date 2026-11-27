"""Measure futex timeout exit to owner clock sample across a same-boot OFF/ON/ON/OFF run."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
from statistics import median
from uuid import UUID

from analyze_pthread_mutex_schedule import one, post_exit_times, report_longer_second, report_resume_cpus, scheduler_events
from validate_pthread_recursive_mutex_trace import (
    BEGIN, DEPTHS, WINDOW_TIME, analyze_log, marker, parse_calls, require,
)


DEFAULT_LOG = Path(__file__).with_name("verify_pthread_recursive_mutex_contention_android35_x86_64_compare.log")
FILTERS = {
    "raw_syscalls/sys_enter": "id == 202",
    "raw_syscalls/sys_exit": "id == 202",
    "sched/sched_switch": 'prev_comm == "mutex_test" || next_comm == "mutex_test"',
    "sched/sched_wakeup": 'comm == "mutex_test"',
}


def timing_windows(console):
    phases = iter(line for line in console if line.startswith(("mutex_", "wait_window")))
    previous_end = 0
    for trial, depth in enumerate(DEPTHS, 1):
        begin = BEGIN.fullmatch(next(phases, ""))
        require(begin and int(begin[2]) == depth, f"missing depth {depth} at trial {trial}")
        condition = int(begin[1], 16) + 80  # two bionic LP64 pthread_mutex_t fields
        for level in range(depth, 0, -1):
            window = WINDOW_TIME.fullmatch(next(phases, ""))
            require(window and int(window[1]) == level, f"missing wait at trial {trial} level {level}")
            start, end = int(window[2]), int(window[3])
            require(previous_end <= start < end, "window times out of order")
            previous_end = end
            require(next(phases, "") == f"mutex_release level={level}", "missing release")
            yield trial, level, condition, start, end
    require(next(phases, None) is None, "extra fixture markers")


def measure(events, owner, condition, start, end, *, stop_durations=None, trace_stops=None):
    # ftrace prints microseconds. The fixture clock sample is in nanoseconds.
    window = [e for e in events if start // 1000 * 1000 <= e.ns <= end]
    finish = one([e for e in window if e.tid == owner and e.kind == "sys_exit" and e.detail == "NR 202 = -110"],
                 "owner ETIMEDOUT exit")
    index = window.index(finish)
    calls = [e for e in window[:index] if e.tid == owner and e.kind in {"sys_enter", "sys_exit"}]
    require(calls and calls[-1].kind == "sys_enter" and calls[-1].detail.startswith(f"NR 202 ({condition:x}, 89, "),
            "timeout entry differs from fixture condition wait")
    times, stops = post_exit_times(window[index + 1:], owner, finish, end,
                                  stop_durations=stop_durations, trace_stops=trace_stops)
    return end - finish.ns, stops, times


def analyze_run(lines, traced, *, window_details=None, resume_windows=None):
    statuses = [line for line in lines if line.startswith("guest_fixture_status=")]
    require(statuses == ["guest_fixture_status=0"], "missing or conflicting fixture status")
    status = lines.index(statuses[0])
    trace_end = lines.index("guest_trace_end")
    require(status < trace_end, "trace boundaries out of order")
    console = lines[:status]
    summaries = [line for line in console if line.startswith("PASS ")]
    require(summaries == [f"PASS recursion_depth={n} trials=5" for n in (1, 3, 8)], "fixture totals differ")
    launcher = int(one([s.removeprefix("launcher_pid=") for s in console if s.startswith("launcher_pid=")], "launcher"))
    records = lines[status + 1:trace_end]
    if traced:
        analyze_log("\n".join(lines), require_timings=True)
        marker_tids = {c.tid for c in parse_calls(records) if marker(c)}
        owner = one(list(marker_tids), "marker writer")
    else:
        require(not records, "unexpected strace output while disabled")
        owner = launcher  # PID 1 forked this child and exec'd the fixture directly.

    sched = lines[lines.index("guest_sched_begin") + 1:lines.index("guest_sched_end")]
    settings = sched[:next((i for i, line in enumerate(sched) if line.startswith("entries:")), len(sched))]
    event_names = [path.replace("/", ":") for path in FILTERS]
    filters = [f"events/{path}/filter={expression}" for path, expression in FILTERS.items()]
    require(sorted(settings[1:]) == sorted(event_names + filters), "unexpected events or filters")
    events = scheduler_events(sched)
    entries = [int(line.split()[1]) for line in sched if line.startswith("entries:")]
    require(len(entries) == 2 and sum(entries) == len(events), "per-CPU event counts differ")
    samples = []
    for trial, level, condition, start, end in timing_windows(console):
        try:
            durations = []
            trace_stops = [] if resume_windows is not None else None
            sample = measure(events, owner, condition, start, end, stop_durations=durations, trace_stops=trace_stops)
            if resume_windows is not None:
                resume_windows.append(trace_stops)
            require(len(durations) == sample[1] and sum(durations) == sample[2]["trace_stopped"],
                    "individual trace stops differ from scheduler totals")
            samples.append(sample)
            if window_details is not None:
                window_details[trial, level] = (sample[0], durations)
        except ValueError as error:
            raise ValueError(f"trial {trial} level {level}: {error}") from error
    return settings, samples, len(events)


def summarize(label, samples):
    intervals = [row[0] for row in samples]
    histogram = dict(sorted(Counter(row[1] for row in samples).items()))
    times = sum((row[2] for row in samples), Counter())
    print(f"{label} windows={len(samples)} median_ms={median(intervals)/1e6:.6f}"
          f" total_ms={sum(intervals)/1e6:.3f} stops_per_window={histogram}"
          f" trace_stopped_ms={times['trace_stopped']/1e6:.3f}")
    return times


def report_state_differences(off, on, window_count):
    total_delta = on.total() - off.total()
    print(f"on_minus_off total_ms={total_delta/1e6:.3f} mean_per_window_ms={total_delta/window_count/1e6:.6f}")
    for state in ("trace_stopped", "runnable", "on_cpu", "other_blocked"):
        delta = on[state] - off[state]
        share = f"{delta/total_delta:.2%}" if total_delta else "n/a"
        print(f"state={state} off_ms={off[state]/1e6:.3f} on_ms={on[state]/1e6:.3f}"
              f" delta_ms={delta/1e6:.3f} share_of_total_delta={share}")


def report_two_stops(label, windows):
    pairs = [stops for stops in windows if len(stops) == 2]
    coverage = f"{label} windows={len(windows)} two_stop_windows={len(pairs)}"
    if not pairs:
        print(coverage)
        return
    first, second = zip(*pairs)
    differences = [a - b for a, b in pairs]
    print(f"{coverage} first_longer={sum(d > 0 for d in differences)}"
          f" second_longer={sum(d < 0 for d in differences)} equal={differences.count(0)}"
          f" first_median_ms={median(first)/1e6:.6f} second_median_ms={median(second)/1e6:.6f}"
          f" median_first_minus_second_ms={median(differences)/1e6:.6f}"
          f" first_total_ms={sum(first)/1e6:.3f} second_total_ms={sum(second)/1e6:.3f}")


def report_window_differences(runs, *, window_details=None):
    off_by_depth = defaultdict(list)
    on_by_depth = defaultdict(list)
    pooled_deltas = []
    for off_run, on_run in ((1, 2), (4, 3)):
        off, on = runs[off_run], runs[on_run]
        require(off.keys() == on.keys(), f"trial or lock level differs between runs {off_run} and {on_run}")
        deltas = {}
        for key, off_ns in off.items():
            trial, _ = key
            depth = DEPTHS[trial - 1]
            on_ns = on[key]
            off_by_depth[depth].append(off_ns)
            on_by_depth[depth].append(on_ns)
            deltas[key] = on_ns - off_ns
        values = deltas.values()
        pooled_deltas.extend(values)
        largest = max(values)
        print(f"off_run={off_run} on_run={on_run} pairs={len(deltas)} on_slower={sum(d > 0 for d in values)}"
              f" min_on_minus_off_ms={min(values)/1e6:.6f} max_on_minus_off_ms={largest/1e6:.6f}")
        print(f"off_run={off_run} on_run={on_run} median_paired_delta_ms={median(values)/1e6:.6f}")
        if window_details is not None:
            for key, delta in deltas.items():
                if delta != largest:
                    continue
                trial, level = key
                off_stops = window_details[off_run][key][1]
                on_stops = window_details[on_run][key][1]
                stopped_delta = sum(on_stops) - sum(off_stops)
                share = f"{stopped_delta/delta:.2%}" if delta else "n/a"
                print(f"peak off_run={off_run} on_run={on_run} trial={trial} depth={DEPTHS[trial-1]} level={level}"
                      f" delta_ms={delta/1e6:.6f} off_stop_ns={off_stops} on_stop_ns={on_stops}"
                      f" trace_stopped_delta_ms={stopped_delta/1e6:.6f} share_of_pair_delta={share}")
    print(f"pooled pairs={len(pooled_deltas)} median_paired_delta_ms={median(pooled_deltas)/1e6:.6f}")
    for depth in sorted(off_by_depth):
        off_median = median(off_by_depth[depth])
        on_median = median(on_by_depth[depth])
        print(f"initial_depth={depth} windows_per_mode={len(off_by_depth[depth])}"
              f" off_median_ms={off_median/1e6:.6f} on_median_ms={on_median/1e6:.6f}"
              f" difference_of_medians_ms={(on_median-off_median)/1e6:.6f}")


def compare(data, *, list_longer_second=False, resume_cpus=False):
    lines = [re.sub(r"^\[\s*\d+\.\d+\] ", "", line) for line in data.decode("utf-8").splitlines()]
    begins = [i for i, s in enumerate(lines) if s.startswith("run_begin ")]
    ends = [i for i, s in enumerate(lines) if s == "run_end"]
    modes = ("off", "on", "on", "off")
    require(len(begins) == len(ends) == len(modes) and lines.count("comparison_complete") == 1, "incomplete capture")
    pooled = {"on": [], "off": []}
    details_by_run = {}
    traced_stops = []
    resume_windows = [] if resume_cpus else None
    settings = boot = None
    for number, (begin, end, mode) in enumerate(zip(begins, ends, modes, strict=True), 1):
        require(begin < end < (begins[number] if number < 4 else lines.index("comparison_complete")), "run bounds differ")
        require(lines[begin] == f"run_begin number={number} strace={mode}", "run order differs")
        run = lines[begin + 1:end]
        boot_id = UUID(one([s.removeprefix("boot_id=") for s in run if s.startswith("boot_id=")], "boot ID"))
        details_by_run[number] = {}
        config, samples, entries = analyze_run(run, mode == "on", window_details=details_by_run[number],
                                              resume_windows=resume_windows if mode == "on" else None)
        require(number == 1 or (config == settings and boot_id == boot), "boot or event settings changed")
        settings, boot = config, boot_id
        summarize(f"run={number} strace={mode} events={entries}", samples)
        pooled[mode].extend(samples)
        if mode == "on":
            stops = [durations for _, durations in details_by_run[number].values()]
            report_two_stops(f"run={number} strace=on", stops)
            traced_stops.extend(stops)
    if list_longer_second:
        windows = (
            (f"run={number}", trial, DEPTHS[trial - 1], level, durations)
            for number, mode in enumerate(modes, 1) if mode == "on"
            for (trial, level), (_, durations) in details_by_run[number].items()
        )
        report_longer_second(windows, "pooled strace=on")
    if resume_windows is not None:
        report_resume_cpus(resume_windows, "pooled strace=on")
    report_two_stops("pooled strace=on", traced_stops)
    totals = {}
    for mode, samples in pooled.items():
        totals[mode] = summarize(f"pooled strace={mode}", samples)
        residual = median(interval - times["trace_stopped"] for interval, _, times in samples)
        print(f"pooled strace={mode} median_excluding_trace_stopped_ms={residual/1e6:.6f}")
    require(len(pooled["off"]) == len(pooled["on"]), "window counts differ between modes")
    report_state_differences(totals["off"], totals["on"], len(pooled["off"]))
    intervals_by_run = {
        number: {key: elapsed for key, (elapsed, _) in windows.items()}
        for number, windows in details_by_run.items()
    }
    report_window_differences(intervals_by_run, window_details=details_by_run)
    print(f"boot_id={boot} capture_sha256={sha256(data).hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="?", default=DEFAULT_LOG)
    parser.add_argument("--list-longer-second", action="store_true",
                        help="list traced two-stop windows with a longer second stop and counts by initial depth")
    parser.add_argument("--resume-cpus", action="store_true", help="group traced two-stop windows by actual switch-in CPU")
    args = parser.parse_args()
    try:
        compare(args.log.read_bytes(), list_longer_second=args.list_longer_second, resume_cpus=args.resume_cpus)
    except (OSError, ValueError) as error:
        parser.exit(1, f"FAIL: {error}\n")
