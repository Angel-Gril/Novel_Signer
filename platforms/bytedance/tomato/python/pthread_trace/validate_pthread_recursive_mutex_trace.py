"""Validate the guest console and strace output of the Android pthread fixture."""

import argparse
import ast
from dataclasses import dataclass
from pathlib import Path
import re
from statistics import median


DEFAULT_LOG = Path(__file__).with_name("verify_pthread_recursive_mutex_contention_android35_x86_64.log")
DEPTHS = [1] * 5 + [3] * 5 + [8] * 5
BEGIN = re.compile(r"mutex_begin (0x[0-9a-f]+) depth=(\d+)")
RELEASE = re.compile(r"mutex_release level=(\d+)")
WINDOW_TIME = re.compile(r"wait_window level=(\d+) start_ns=(\d+) end_ns=(\d+)")
MARKER_WRITE = re.compile(r'write\(2, "((?:mutex_begin|mutex_release|wait_window) [^"]+)\\n", (\d+)\)\s+= (\d+)')
QUOTED = r'"(?:[^"\\]|\\.)*"'
IOV = re.compile(r"\{iov_base=(" + QUOTED + r"), iov_len=(\d+)\}")


def require(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Call:
    start: int
    end: int
    tid: int
    text: str


@dataclass(frozen=True)
class WindowTiming:
    remaining_at_start_ns: int
    after_deadline_ns: int

    @property
    def duration_ns(self):
        return self.remaining_at_start_ns + self.after_deadline_ns


def parse_calls(lines):
    pending = {}
    calls = []
    for number, line in enumerate(lines, 1):
        match = re.fullmatch(r"(\d+)\s+(.+)", line)
        require(match, f"unexpected strace record at trace line {number}")
        tid, text = int(match[1]), match[2]
        resumed = re.fullmatch(r"<\.\.\. (\w+) resumed>\s*(.*)", text)
        if resumed:
            require(tid in pending, f"unmatched return at trace line {number}")
            start, prefix = pending.pop(tid)
            require(prefix.startswith(resumed[1] + "("), f"syscall mismatch at trace line {number}")
            calls.append(Call(start, number, tid, prefix + resumed[2]))
        else:
            require(tid not in pending, f"missing syscall return for thread {tid}")
            if text.endswith("<unfinished ...>"):
                pending[tid] = number, text.removesuffix("<unfinished ...>").rstrip()
            else:
                calls.append(Call(number, number, tid, text))
    require(not pending, f"trace ended during syscalls for threads {list(pending)}")
    return sorted(calls, key=lambda call: call.start)


def marker(call):
    if not call.text.startswith(('write(2, "mutex_', 'write(2, "wait_window')):
        return None
    match = MARKER_WRITE.fullmatch(call.text)
    require(match and int(match[2]) == int(match[3]) == len(match[1]) + 1,
            f"incomplete fixture marker at trace line {call.start}")
    return match[1]


def successful_exit(calls, tid, role):
    exit_call = None
    for call in calls:
        if call.tid != tid:
            continue
        require(exit_call is None, f"record after {role} exit at trace line {call.start}")
        if call.text.startswith("+++"):
            require(call.text == "+++ exited with 0 +++", f"unsuccessful {role} exit at trace line {call.start}")
            exit_call = call
    require(exit_call is not None, f"missing successful {role} exit")
    return exit_call


def stdout_buffer(quoted, size, context):
    require(re.fullmatch(QUOTED, quoted), f"{context}: incomplete buffer")
    try:
        data = ast.literal_eval("b" + quoted)
    except (SyntaxError, ValueError) as error:
        raise ValueError(f"{context}: invalid byte string") from error
    require(len(data) == int(size), f"{context}: buffer length differs")
    return data


def validate_stdout(calls, owner, summaries):
    output = bytearray()
    expected = ("\n".join(summaries) + "\n").encode("ascii")
    write_lines = []
    for call in calls:
        if not call.text.startswith(("write(1,", "writev(1,")):
            continue
        context = f"stdout at trace line {call.start}"
        require(call.tid == owner, f"{context}: unexpected writer")
        match = re.fullmatch(r"(writev?)\(1, (.*), (\d+)\)\s+= (-1 [A-Z0-9_]+ \([^)]*\)|\d+)", call.text)
        require(match, f"{context}: malformed write")
        operation, buffer, count, result = match.groups()
        if operation == "writev":
            vectors = list(IOV.finditer(buffer))
            require(buffer == "[" + ", ".join(v[0] for v in vectors) + "]"
                    and len(vectors) == int(count), f"{context}: incomplete iovec")
            data = b"".join(stdout_buffer(v[1], v[2], context) for v in vectors)
        else:
            data = stdout_buffer(buffer, count, context)
        if not result.startswith("-1 "):
            written = int(result)
            require(written <= len(data), f"{context}: result exceeds requested length")
            output.extend(data[:written])
            require(len(output) <= len(expected), "stdout exceeds console summaries")
            write_lines.extend([call.start] * written)
    require(output == expected, "stdout and console summaries differ")
    return write_lines


def validate_observation_windows(calls, mutex, owner, start, releases):
    # In this Android LP64 fixture two 40-byte pthread_mutex_t fields precede changed.
    condition = int(mutex, 16) + 2 * 40
    timeout = re.compile(
        rf"futex\({condition:#x}, FUTEX_WAIT_BITSET_PRIVATE, \d+, "
        r"\{tv_sec=(\d+), tv_nsec=(\d{1,9})\}, FUTEX_BITSET_MATCH_ANY\)\s+= -1 ETIMEDOUT(?: \(.*\))?"
    )
    observations = [(call, match) for call in calls if call.tid == owner and (match := timeout.fullmatch(call.text))]
    windows = []
    for level, release in releases:
        matches = [(call, match) for call, match in observations if start < call.start and call.end < release.start]
        require(len(matches) == 1, f"expected one observation timeout before releasing level {level}, found {len(matches)}")
        call, match = matches[0]
        # FUTEX_WAIT_BITSET without FUTEX_CLOCK_REALTIME uses an absolute monotonic deadline.
        deadline_ns = int(match[1]) * 1_000_000_000 + int(match[2])
        windows.append((level, call.end, release.start, deadline_ns))
        start = release.end
    return windows


def validate_trial(calls, address, depth):
    owner = calls[0].tid
    releases = []
    target = []
    for call in calls[1:]:
        message = marker(call)
        if message and not message.startswith("wait_window "):
            match = RELEASE.fullmatch(message)
            require(match and call.tid == owner, "unexpected release marker or owner")
            releases.append((int(match[1]), call))
        if call.text.startswith(f"futex({address}, "):
            target.append(call)
    require([level for level, _ in releases] == list(range(depth, 0, -1)), "release levels differ")
    require(len(target) in (3, 4), "missing or extra futex on the recorded mutex address")
    timed, blocking, wake = target[:3]
    wait_prefix = re.escape(f"futex({address}, FUTEX_WAIT_BITSET_PRIVATE, ")
    timed_pattern = wait_prefix + r"(\d+), \{tv_sec=\d+, tv_nsec=\d+\}, FUTEX_BITSET_MATCH_ANY\)\s+= -1 ETIMEDOUT(?: \(.*\))?"
    blocking_pattern = wait_prefix + r"(\d+), NULL, FUTEX_BITSET_MATCH_ANY\)\s+= 0"
    wake_pattern = re.escape(f"futex({address}, FUTEX_WAKE_PRIVATE, 1)") + r"\s+= "
    timed_wait = re.fullmatch(timed_pattern, timed.text)
    blocking_wait = re.fullmatch(blocking_pattern, blocking.text)
    require(timed_wait, "missing timed-out wait")
    require(blocking_wait, "missing successful blocking wait")
    # Android 15 LP64, process-private recursive mutex: type in bit 14,
    # extra acquisitions from bit 2, contended state 2 in the low two bits.
    expected_word = (1 << 14) | ((depth - 1) << 2) | 2
    for kind, wait in (("timed", timed_wait), ("blocking", blocking_wait)):
        require(int(wait[1]) == expected_word, f"{kind} wait value {wait[1]}, expected {expected_word}")
    require(timed.tid == blocking.tid != owner, "waits must belong to the same non-owner")
    require(wake.tid == owner and re.fullmatch(wake_pattern + "1", wake.text),
            "owner did not wake exactly one waiter")
    require(timed.end < blocking.start < releases[0][1].start, "waiter was not blocked before release")
    require(releases[-1][1].end < wake.start < blocking.end, "wake occurred outside final release")
    windows = validate_observation_windows(calls, address, owner, timed.end, releases)
    if len(target) == 4:
        last = target[3]
        require(last.tid == blocking.tid and last.start > blocking.end
                and re.fullmatch(wake_pattern + "0", last.text), "unexpected wake by new owner")
    require(all(call.tid in (owner, blocking.tid) for call in calls), "record from outside the trial's two threads")
    waiter_exit = successful_exit(calls, blocking.tid, "waiter")
    require(waiter_exit.start > blocking.end, "waiter exit before blocking wait returned")
    # strace can print the waiter's exit notice after pthread_join returns.
    # Use its actual calls and any owner wait on the kernel's clear_child_tid word.
    join_wait = re.compile(rf"futex\(0x[0-9a-f]+, FUTEX_WAIT, {blocking.tid}, NULL\)")
    completion = max(call.end for call in calls if call == wake
                     or (call.tid == blocking.tid and call != waiter_exit)
                     or (call.tid == owner and join_wait.match(call.text)))
    return completion, windows


def analyze_log(log, *, require_timings=False):
    lines = [re.sub(r"^\[\s*\d+\.\d+\]\s+", "", line) for line in log.splitlines()]
    statuses = [line for line in lines if line.startswith("guest_fixture_status=")]
    require(statuses == ["guest_fixture_status=0"], "missing successful guest status")
    require(lines.count("guest_trace_end") == 1, "missing or duplicate trace end")
    start, end = lines.index(statuses[0]), lines.index("guest_trace_end")
    require(start < end, "guest trace boundaries out of order")
    console = lines[:start]
    summaries = [line for line in console if line.startswith("PASS recursion_depth=")]
    require(summaries == [f"PASS recursion_depth={n} trials=5" for n in (1, 3, 8)], "fixture totals differ")
    calls = parse_calls(lines[start + 1:end])
    markers = [(i, message) for i, call in enumerate(calls) if (message := marker(call))]
    require([m for _, m in markers] == [line for line in console if line.startswith(("mutex_", "wait_window"))],
            "console and traced phase markers differ")
    trials = [(i, match) for i, message in markers if (match := BEGIN.fullmatch(message))]
    require([int(m[2]) for _, m in trials] == DEPTHS, "expected five trials at each depth 1, 3 and 8")
    owner = calls[trials[0][0]].tid
    require(successful_exit(calls, owner, "fixture") == calls[-1], "records after fixture exit")
    write_lines = validate_stdout(calls, owner, summaries)
    group_end_lines = {}
    windows = []
    for trial_number, (index, match) in enumerate(trials, 1):
        stop = trials[trial_number][0] if trial_number < len(trials) else len(calls)
        try:
            require(calls[index].tid == owner, "fixture owner changed")
            depth = int(match[2])
            group_end_lines[depth], trial_windows = validate_trial(calls[index:stop], match[1], depth)
            windows.extend(trial_windows)
        except ValueError as error:
            raise ValueError(f"trial {trial_number} (depth {match[2]}): {error}") from error
    offset = 0
    for (depth, end_line), summary in zip(group_end_lines.items(), summaries, strict=True):
        require(write_lines[offset] > end_line,
                f"stdout at trace line {write_lines[offset]} before completion of depth {depth} group")
        offset += len(summary) + 1
    timings = [(calls[i], msg) for i, msg in markers if msg.startswith("wait_window ")]
    window_timings = []
    if timings or require_timings:
        require(len(timings) == len(windows), "missing or extra window timing records")
        previous_end = 0
        for (call, msg), (level, timeout_end, release_start, deadline_ns) in zip(timings, windows):
            match = WINDOW_TIME.fullmatch(msg)
            require(match and int(match[1]) == level, "incorrect timing record or level")
            require(call.tid == owner and timeout_end < call.start <= call.end < release_start,
                    "timing record outside its completed wait window")
            begin, end = int(match[2]), int(match[3])
            require(previous_end <= begin < end, "non-monotonic window timestamps")
            require(end >= deadline_ns, "window ended before its futex timeout deadline")
            window_timings.append(WindowTiming(deadline_ns - begin, end - deadline_ns))
            previous_end = end
    return len(trials), sum(int(match[2]) - 1 for _, match in trials), window_timings


def validate_log(log, *, require_timings=False):
    trials, partial, timings = analyze_log(log, require_timings=require_timings)
    return trials, partial, [sample.duration_ns for sample in timings]


def validate(log):
    trials, partial, _ = analyze_log(log)
    return trials, partial


def summarize_ms(values_ns):
    return (f"min_ms={min(values_ns) / 1e6:.3f} median_ms={median(values_ns) / 1e6:.3f}"
            f" max_ms={max(values_ns) / 1e6:.3f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path, nargs="?", default=DEFAULT_LOG)
    parser.add_argument("--require-timings", action="store_true", help="require monotonic timestamps for every wait")
    args = parser.parse_args()
    try:
        trials, partial, timings = analyze_log(args.log.read_text(encoding="utf-8"), require_timings=args.require_timings)
    except (OSError, ValueError) as error:
        parser.exit(1, f"FAIL: {error}\n")
    print(f"PASS trials={trials} partial_releases_without_wake={partial} final_wakes={trials}"
          f" owner_observation_timeouts={trials + partial}")
    if timings:
        print(f"measured_windows={len(timings)} {summarize_ms([s.duration_ns for s in timings])}")
        short = [s for s in timings if s.duration_ns < 40_000_000]
        for label, samples in (("all", timings), ("under_40ms", short)):
            print(f"group={label} windows={len(samples)}")
            if samples:
                print("  remaining_at_start", summarize_ms([s.remaining_at_start_ns for s in samples]))
                print("  after_deadline", summarize_ms([s.after_deadline_ns for s in samples]))


if __name__ == "__main__":
    main()
