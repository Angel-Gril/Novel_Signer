"""Pair Android x86_64 futex timeouts with timer and scheduler events in one guest capture."""

import argparse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import re
from statistics import median

from validate_pthread_recursive_mutex_trace import BEGIN, WINDOW_TIME, analyze_log, marker, parse_calls, require


DEFAULT_LOG = Path(__file__).with_name("verify_pthread_recursive_mutex_contention_android35_x86_64_sched.log")
EVENT = re.compile(r"\s*.+-(\d+)\s+\[(\d+)\]\s+\S+\s+(\d+)\.(\d{6}): (\w+): (.*)")


@dataclass(frozen=True)
class Event:
    tid: int
    cpu: int
    ns: int
    kind: str
    detail: str


@dataclass(frozen=True)
class TraceStop:
    duration_ns: int
    stop_cpu: int
    resume_cpu: int


def post_exit_times(events, owner, finish, end, *, stop_durations=None, trace_stops=None):
    """Account for scheduler residency between syscall exit and the owner's clock read."""
    state, cpu, since = "on_cpu", finish.cpu, finish.ns
    times = Counter()
    stops = 0
    pending_duration = None
    for event in events:
        if event.ns > end:
            continue
        if event.kind == "sched_switch" and f"prev_pid={owner} " in event.detail:
            require(state == "on_cpu" and cpu == event.cpu, "owner switched out while not running on this CPU")
            match = re.search(r"\bprev_state=(\S+) ", event.detail)
            require(match, "missing switch-out state")
            reason = match[1]
            if reason == "t":
                next_state = "trace_stopped"
                stops += 1
            elif reason in ("R", "R+"):
                next_state = "runnable"
            else:
                next_state = "other_blocked"
        elif event.kind == "sched_wakeup" and f"comm=mutex_test pid={owner} " in event.detail:
            require(state in ("trace_stopped", "other_blocked"), "owner wakeup without a blocked interval")
            next_state = "runnable"
        elif event.kind == "sched_switch" and f"next_pid={owner} " in event.detail:
            require(state == "runnable", "owner switched in without a runnable interval")
            if pending_duration is not None:
                trace_stops.append(TraceStop(pending_duration, cpu, event.cpu))
                pending_duration = None
            next_state, cpu = "on_cpu", event.cpu
        else:
            continue
        require(since <= event.ns, "owner scheduling timestamps out of order")
        duration = event.ns - since
        times[state] += duration
        if state == "trace_stopped" and stop_durations is not None:
            stop_durations.append(duration)
        if state == "trace_stopped" and trace_stops is not None:
            # The wakeup ends the stop. The next switch-in identifies the CPU that resumes the owner.
            pending_duration = duration
        state, since = next_state, event.ns
    require(state == "on_cpu", "owner not running at sample time")
    times[state] += end - since
    require(times.total() == end - finish.ns, "post-exit scheduler accounting differs")
    return times, stops


def one(items, label):
    require(len(items) == 1, f"expected one {label}, found {len(items)}")
    return items[0]


def scheduler_events(lines):
    require(any("[mono]" in line for line in lines), "missing monotonic trace clock")
    for counter in ("overrun", "commit overrun", "dropped events"):
        require([line for line in lines if line.startswith(counter + ":")] == [counter + ": 0"] * 2,
                f"incomplete CPU buffers: {counter}")
    counts = one([m for line in lines if (m := re.search(r"entries-in-buffer/entries-written: (\d+)/(\d+)", line))],
                 "ftrace header")
    events = []
    for line in lines:
        match = EVENT.fullmatch(line)
        if match:
            tid, cpu, sec, usec, kind, detail = match.groups()
            events.append(Event(int(tid), int(cpu), int(sec) * 10**9 + int(usec) * 1000, kind, detail))
    require(len(events) == int(counts[1]) == int(counts[2]), "incomplete ftrace event stream")
    return events


def _window_schedule(events, owner, condition, begin, deadline, end, *, stop_durations=None, trace_stops=None):
    # ftrace prints microseconds, guest markers use nanoseconds.
    window = [e for e in events if begin // 1000 * 1000 <= e.ns <= end + 999]
    prefix = f"NR 202 ({condition:x}, 89, "  # x86_64 futex, FUTEX_WAIT_BITSET_PRIVATE
    finish = one([e for e in window if e.tid == owner and e.kind == "sys_exit" and e.detail == "NR 202 = -110"],
                 "owner ETIMEDOUT syscall exit")
    exits_at = window.index(finish)
    entries = [i for i, e in enumerate(window[:exits_at]) if e.tid == owner and e.kind == "sys_enter"]
    require(entries and window[entries[-1]].detail.startswith(prefix), "timeout syscall address or operation differs")
    inside = window[entries[-1] + 1:exits_at]
    wake = one([e for e in inside if e.kind == "sched_wakeup" and f"comm=mutex_test pid={owner} " in e.detail],
               "owner wakeup within futex")
    wi = inside.index(wake)
    sleeping = [e for e in inside[:wi] if e.kind == "sched_switch" and f"prev_pid={owner} " in e.detail]
    require(sleeping and "prev_state=S " in sleeping[-1].detail, "missing interruptible sleep before wakeup")
    timer_events = [e for e in inside if e.cpu == wake.cpu and e.kind.startswith("hrtimer_expire_")]
    before = [e for e in inside[:wi] if e.cpu == wake.cpu and e.kind.startswith("hrtimer_expire_")]
    # A remote wakeup can be recorded after the originating CPU left the timer callback.
    local_timer = bool(before and before[-1].kind == "hrtimer_expire_entry"
                       and "function=hrtimer_wakeup " in before[-1].detail)
    if local_timer:
        timer = before[-1]
        following = timer_events[timer_events.index(timer) + 1:]
        require(following and following[0].kind == "hrtimer_expire_exit"
                and following[0].detail.split()[0] == timer.detail.split()[0], "timer exit identity differs")
    switches = [e for e in inside[wi+1:] if e.kind == "sched_switch" and f"next_pid={owner} " in e.detail]
    require(switches, "missing switch to owner after wakeup")
    points = [deadline, wake.ns, switches[0].ns, finish.ns, end]
    require(points == sorted(points), "deadline, wakeup, run or return time out of order")
    times, stops = post_exit_times(window[exits_at+1:], owner, finish, end,
                                  stop_durations=stop_durations, trace_stops=trace_stops)
    return tuple(b - a for a, b in zip(points, points[1:])), local_timer, times, stops


def stages(events, owner, condition, begin, deadline, end):
    return _window_schedule(events, owner, condition, begin, deadline, end)[:2]


def analyze_windows(log, *, stop_windows=None, resume_windows=None):
    _, _, samples = analyze_log(log, require_timings=True)
    lines = [re.sub(r"^\[\s*[\d.]+\]\s+", "", line) for line in log.splitlines()]
    calls = parse_calls(lines[lines.index("guest_fixture_status=0") + 1:lines.index("guest_trace_end")])
    events = scheduler_events(lines[lines.index("guest_sched_begin") + 1:lines.index("guest_sched_end")])
    rows = []
    trial = 0
    for call in calls:
        message = marker(call) or ""
        if match := BEGIN.fullmatch(message):
            trial += 1
            condition = int(match[1], 16) + 80
            owner = call.tid
            depth = int(match[2])
        elif match := WINDOW_TIME.fullmatch(message):
            level, begin, end = map(int, match.groups())
            deadline = end - samples[len(rows)].after_deadline_ns
            try:
                durations = [] if stop_windows is not None else None
                trace_stops = [] if resume_windows is not None else None
                schedule = _window_schedule(events, owner, condition, begin, deadline, end,
                                            stop_durations=durations, trace_stops=trace_stops)
                if resume_windows is not None:
                    resume_windows.append(trace_stops)
                if stop_windows is not None:
                    _, _, times, stops = schedule
                    require(len(durations) == stops and sum(durations) == times["trace_stopped"],
                            "individual trace stops differ from scheduler totals")
                    stop_windows.append(("historical", trial, depth, level, durations))
            except ValueError as error:
                raise ValueError(f"trial {trial} depth {depth} level {level}: {error}") from error
            rows.append((trial, depth, level, *schedule))
    require(len(rows) == len(samples), "incomplete schedule pairing")
    return rows


def analyze(log):
    return [row[:5] for row in analyze_windows(log)]


def report_longer_second(windows, label):
    totals, two_stops, longer = Counter(), Counter(), Counter()
    for source, trial, depth, level, durations in windows:
        totals[depth] += 1
        if len(durations) != 2:
            continue
        two_stops[depth] += 1
        first, second = durations
        if second > first:
            longer[depth] += 1
            print(f"longer_second {source} trial={trial} depth={depth} level={level}"
                  f" first_ns={first} second_ns={second} second_minus_first_ns={second - first}")
    for depth in sorted(totals):
        print(f"stop_order_by_depth {label} depth={depth} windows={totals[depth]}"
              f" two_stop_windows={two_stops[depth]} second_longer={longer[depth]}")


def report_resume_cpus(windows, label):
    counts = {False: Counter(), True: Counter()}
    for stops in windows:
        if len(stops) == 2:
            first, second = (stop.duration_ns for stop in stops)
            crossed = any(stop.stop_cpu != stop.resume_cpu for stop in stops)
            if first == second:
                counts[crossed]["equal"] += 1
            elif first > second:
                counts[crossed]["first_longer"] += 1
            else:
                counts[crossed]["second_longer"] += 1
    print(f"resume_cpus {label} windows={len(windows)} two_stop_windows={sum(c.total() for c in counts.values())}")
    for crossed, group in counts.items():
        location = "any_cross_cpu" if crossed else "both_same_cpu"
        print(f"resume_cpus {label} location={location} first_longer={group['first_longer']}"
              f" second_longer={group['second_longer']} equal={group['equal']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="?", default=DEFAULT_LOG)
    parser.add_argument("--list-longer-second", action="store_true",
                        help="list two-stop windows with a longer second stop and counts by initial depth")
    parser.add_argument("--resume-cpus", action="store_true", help="group two-stop windows by actual switch-in CPU")
    args = parser.parse_args()
    stop_windows = [] if args.list_longer_second else None
    resume_windows = [] if args.resume_cpus else None
    try:
        rows = analyze_windows(args.log.read_text(encoding="utf-8"), stop_windows=stop_windows,
                               resume_windows=resume_windows)
    except (OSError, ValueError) as error:
        parser.exit(1, f"FAIL: {error}\n")
    trial, depth, level, worst, _, worst_times, _ = max(rows, key=lambda row: sum(row[3]))
    print(f"windows={len(rows)} max_after_deadline_ms={sum(worst)/1e6:.3f} trial={trial} depth={depth} level={level}")
    print(f"wakeups_inside_local_timer_callback={sum(row[4] for row in rows)}")
    names = ("deadline_to_wake", "wake_to_run", "run_to_sys_exit", "sys_exit_to_sample")
    for i, name in enumerate(names):
        values = [row[3][i] for row in rows]
        print(f"{name}: median_ms={median(values)/1e6:.3f} max_ms={max(values)/1e6:.3f} worst_window_ms={worst[i]/1e6:.3f}")
    total_ns = sum(row[3][-1] for row in rows)
    print(f"post_exit_trace_stops={sum(row[6] for row in rows)} post_exit_total_ms={total_ns/1e6:.3f}")
    for state in ("trace_stopped", "runnable", "on_cpu", "other_blocked"):
        values = [row[5][state] for row in rows]
        print(f"post_exit_{state}: total_ms={sum(values)/1e6:.3f} share={sum(values)/total_ns:.1%}"
              f" median_ms={median(values)/1e6:.3f} worst_window_ms={worst_times[state]/1e6:.3f}")
    if stop_windows is not None:
        report_longer_second(stop_windows, "historical")
    if resume_windows is not None:
        report_resume_cpus(resume_windows, "historical")


if __name__ == "__main__":
    main()
