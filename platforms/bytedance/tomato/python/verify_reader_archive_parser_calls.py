"""Check marked archive queries and compare their manifest warnings with reader logcat."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re


ROW = re.compile(r"\s*(\d+\.\d+)\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+(\w+)\s*:\s?(.*)")
QUERIES = r"Unknown element under <manifest>: queries at "
NO_ACTION = r"No actions in intent filter at "
DUPLICATE_PREFIX = ("Ignoring duplicate uses-permissions/uses-permissions-sdk-m: android.permission.ACCESS_NETWORK_STATE"
                    " in package: com.dragon.read at: Binary XML file line #")
DUPLICATE = DUPLICATE_PREFIX + "17"
CONTROL_PATH = r"/data/local/tmp/[^/\s]+/update\.apk\.part"
READER_PATH = r"/(?:storage/emulated/0|sdcard)/Android/data/com\.dragon\.read/files/update/update\.apk\.part"
FAILURE = "(notifyNotification)notification is disable, id = 2131832594"


def log_rows(path):
    with path.open(encoding="utf8", errors="replace") as log:
        for line in log:
            if row := ROW.fullmatch(line.rstrip("\r\n")):
                yield row.groups()


def warning(message, path_pattern, lines=(17, 69, 840)):
    duplicate, queries, no_action = lines
    if message == DUPLICATE_PREFIX + str(duplicate):
        return duplicate, None
    for prefix, number in ((QUERIES, queries), (NO_ACTION, no_action)):
        if match := re.fullmatch(prefix + "(" + path_pattern + ") Binary XML file line #" + str(number), message):
            return number, match[1]
    return None


def verify_control(folder):
    result = (folder / "combined-result.txt").read_text().strip()
    identity = re.fullmatch(r"archive_version=7\.4\.7\.32 installed_version=7\.2\.5\.32 signatures_equal=false pid=(\d+)", result)
    if not identity:
        raise ValueError("unexpected control identity")
    phases = ("single", "installed", "pair1", "pair2")
    markers = iter(f"{edge} {phase}" for phase in phases for edge in ("begin", "end"))
    counts = {}
    phase = thread = archive = None
    for _, pid, tid, tag, message in log_rows(folder / "combined.log"):
        if pid != identity[1]:
            continue
        if tag == "ReaderParseControl":
            if message != next(markers, None) or (thread is not None and tid != thread):
                raise ValueError("unexpected query marker or thread")
            thread = tid
            edge, label = message.split()
            phase = label if edge == "begin" else None
            if phase:
                counts[phase] = []
        elif tag == "PackageParser":
            hit = warning(message, CONTROL_PATH)
            if phase is None or tid != thread or hit is None:
                raise ValueError("unattributed parser warning in control process")
            number, path = hit
            if path and archive and path != archive:
                raise ValueError("control archive path changed")
            archive = path or archive
            counts[phase].append(number)
    if next(markers, None) or counts != {key: [] if key == "installed" else [17, 69, 840] for key in phases}:
        raise ValueError("incomplete control sequence")
    return counts


def parser_events(path):
    pending = {}
    for stamp, pid, tid, tag, message in log_rows(path):
        key = pid, tid
        if tag == "PackageParser":
            hit = warning(message, READER_PATH)
            previous = pending.pop(key, None)
            if hit == (17, None):
                pending[key] = (stamp, hit)
            elif hit and previous:
                first, prior_hit = previous
                if hit[0] == 69 and prior_hit == (17, None):
                    pending[key] = (first, hit)
                elif hit[0] == 840 and prior_hit == (69, hit[1]):
                    yield "group", pid, tid, first, stamp
        elif tag == "UpdateHelper" and message == FAILURE:
            pending = {key: hit for key, hit in pending.items() if key[0] != pid}
            yield "failure", pid, tid, stamp, stamp


def reader_failures(path):
    groups = defaultdict(int)
    failures = []
    for event, pid, _, _, _ in parser_events(path):
        if event == "group":
            groups[pid] += 1
        else:
            failures.append(groups.pop(pid, 0))
    return failures


def microseconds(stamp):
    if not re.fullmatch(r"\d+\.\d{6}", stamp):
        raise ValueError("expected device epoch in microseconds")
    return int(stamp.replace(".", ""))


def path_observation_times(folder):
    seen, absent = (folder / "observations.txt").read_text().splitlines()
    seen_label, first = seen.split()
    absent_label, last, missing = absent.split()
    if (seen_label, absent_label) != ("seen", "absent"):
        raise ValueError("expected one appearance followed by one disappearance")
    start = microseconds((folder / "ready").read_text().strip())
    end = microseconds((folder / "done").read_text().strip())
    first, last, missing = map(microseconds, (first, last, missing))
    if not start <= first <= last <= missing <= end:
        raise ValueError("unordered or out-of-window file observations")
    return start, first, last, missing, end


def observed_failure(folder, start, end):
    in_window = [(microseconds(t), int(pid)) for t, pid, _, tag, msg in log_rows(folder / "app.log")
                 if tag == "UpdateHelper" and msg == FAILURE and start <= microseconds(t) <= end]
    if len(in_window) != 1:
        raise ValueError("expected one failure notice during path observation")
    return in_window[0]


def disappearance_to_notice(folder, *, marked_window=None, host_failures=None):
    start, first, last, missing, end = path_observation_times(folder)
    notice, pid = observed_failure(folder, start, end)
    if marked_window is not None:
        begin_after, end_before = marked_window
        if not (start <= begin_after <= first and missing + 1 <= end_before <= end
                and begin_after <= notice and notice + 1 <= end_before):
            raise ValueError("path observations or notice outside confirmed update window")
        if host_failures != [(notice // 1000, pid)]:
            raise ValueError("host and path observer failure notices differ")
    # A displayed microsecond denotes a bin. The last positive check follows its
    # timestamp, and the first negative check precedes its timestamp.
    return {"lower_us": notice - (missing + 1), "upper_us": notice + 1 - last}


def destination_samples(folder, marked_window):
    start, first, _, missing, end = path_observation_times(folder)
    notice, _ = observed_failure(folder, start, end)
    lower, upper = marked_window
    samples = []
    previous = max(lower, first)
    for line in (folder / "destination.txt").read_text(encoding="ascii").splitlines():
        a, b, src, dst = line.split()
        a, b = microseconds(a), microseconds(b)
        if not previous <= a <= b < upper or src not in ("0", "1") or dst not in ("0", "1"):
            raise ValueError("invalid destination sample or timestamp")
        samples.append((a, b, src == "1", dst == "1"))
        previous = b
    if not any(src for _, _, src, _ in samples) or not any(a >= missing + 1 and not src for a, _, src, _ in samples):
        raise ValueError("missing source appearance or post-removal control")
    prior = next((row for row in reversed(samples) if row[1] < notice), None)
    later = next((row for row in samples if row[0] > notice), None)
    if not prior or not later:
        raise ValueError("destination samples do not bracket the notice")
    # Each actual file check may be anywhere within its enclosing pair of timestamps.
    gap = max(right[1] + 1 - left[0] for left, right in zip(samples, samples[1:]))
    return {"samples": len(samples), "source_regular_samples": sum(row[2] for row in samples),
            "destination_regular_samples": sum(row[3] for row in samples), "max_gap_upper_us": gap,
            "before_notice": {"regular": prior[3], "within_us": notice + 1 - prior[0]},
            "after_notice": {"regular": later[3], "within_us": later[1] + 1 - notice}}


def pathname_checks(folder):
    start = microseconds((folder / "ready").read_text().strip())
    stop = microseconds((folder / "done").read_text().strip())
    samples = []
    previous_end = start
    for line in (folder / "pathname_stats.txt").read_text().splitlines():
        begin, end, device, inode, links, size = line.split()
        a, b = microseconds(begin), microseconds(end)
        if not previous_end <= a <= b <= stop:
            raise ValueError("unordered pathname stat timestamps")
        identity = tuple(map(int, (device, inode, links, size)))
        if min(identity) < 0 or identity[2] == 0:
            raise ValueError("invalid linked pathname identity")
        samples.append((a, b, identity))
        previous_end = b
    if not samples:
        raise ValueError("missing pathname stat observations")
    events = [row for row in parser_events(folder / "app.log") if start <= microseconds(row[3])
              <= microseconds(row[4]) <= stop]
    notices = [(pid, microseconds(last)) for kind, pid, _, _, last in events if kind == "failure"]
    if len(notices) != 1:
        raise ValueError("expected one failure in pathname observation window")
    failure_pid, notice = notices[0]
    samples = [s for s in samples if s[1] < notice]
    groups = []
    for kind, pid, _, first, last in events:
        begin, end = microseconds(first), microseconds(last)
        if kind != "group" or pid != failure_pid or end >= notice:
            continue
        # Strict comparisons exclude same-microsecond and overlapping stat calls.
        prior = next((s for s in reversed(samples) if s[1] < begin), None)
        later = next((s for s in samples if s[0] > end), None)
        groups.append({
            "prior_stat_within_us": begin + 1 - prior[0] if prior else None,
            "next_stat_within_us": later[1] + 1 - end if later else None,
            "matching_device_inode_links_size": prior[2] == later[2] if prior and later else None,
            "next_stat_bytes": later[2][3] if later else None,
            "last_stat_at_least_us_after_group": samples[-1][0] - (end + 1) if later else None,
        })
    return {"successful_stats_before_notice": len(samples), "warning_groups": groups}


def timed_archive_queries(capture, folder):
    ready, opened, line = capture.read_text(encoding="utf8").splitlines()
    result = json.loads(line)
    reference = {"package": "com.dragon.read", "version": "7.4.7.32",
                 "signatures": ["c6bbd352ee9ccfbdec729ba9260d5fd8a48ca163379ff2c0d741dd2ec2bfd0d9"]}
    if ((ready, opened, result["mode"]) != ("ready", "opened", "sample")
            or result["same_inode"] is not True or (result["links_at_open"], result["links_after"]) != (1, 0)
            or result["bytes_after"] != 153523611 or result["path_after"] is not None
            or result["descriptor_after"] != reference):
        raise ValueError("archive identity or post-removal control failed")
    start, _, last, missing, stop = path_observation_times(folder)
    events = [r for r in parser_events(folder / "app.log") if start <= microseconds(r[3]) <= microseconds(r[4]) <= stop]
    notices = [r for r in events if r[0] == "failure"]
    if len(notices) != 1:
        raise ValueError("expected one reader failure in observation window")
    _, pid, _, _, stamp = notices[0]
    notice = microseconds(stamp)
    groups = [microseconds(r[4]) for r in events if r[0] == "group" and r[1] == pid and microseconds(r[4]) < notice]
    if not groups or not 1 <= len(result["path_queries"]) <= 4:
        raise ValueError("missing parser group or invalid query count")
    output = []
    previous_end_ms = -1
    for sample in result["path_queries"]:
        a, b = sample["start_ms"], sample["end_ms"]
        archive = sample["archive"]
        if (type(a) is not int or type(b) is not int or not previous_end_ms <= a <= b
                or not start <= a * 1000 <= (b + 1) * 1000 <= stop or archive not in (None, reference)):
            raise ValueError("invalid archive query sample")
        output.append({"matched_archive": archive is not None,
                       "reader_groups_finished_before_start": sum(t + 1 <= a * 1000 for t in groups),
                       "started_before_path_disappeared": (a + 1) * 1000 <= last,
                       "finished_after_path_disappeared": missing + 1 <= b * 1000,
                       "failure_minus_query_end_lower_us": notice - (b + 1) * 1000,
                       "failure_minus_query_end_upper_us": notice + 1 - b * 1000})
        previous_end_ms = b
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("reader_logs", type=Path, nargs="*",
                        help="application logs to analyze individually, in argument order")
    parser.add_argument("--path-observer", type=Path, help="device capture with a single file disappearance")
    parser.add_argument("--timed-queries", type=Path, help="sample-mode archive query output from the same run")
    args = parser.parse_args()
    if args.timed_queries and not args.path_observer:
        parser.error("--timed-queries requires --path-observer")
    report = {"control": verify_control(args.control),
              "recorded_groups_before_failure": [reader_failures(p) for p in args.reader_logs]}
    if args.path_observer:
        report["notice_minus_disappearance"] = disappearance_to_notice(args.path_observer)
        if (args.path_observer / "pathname_stats.txt").exists():
            report["pathname_checks"] = pathname_checks(args.path_observer)
        if args.timed_queries:
            report["timed_archive_queries"] = timed_archive_queries(args.timed_queries, args.path_observer)
    print(json.dumps(report, indent=2))
