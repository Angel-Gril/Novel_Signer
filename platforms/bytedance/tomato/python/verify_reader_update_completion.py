"""Read the cloud reader's update-directory, activity and package-session observations."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import re


STAMP = re.compile(r"\d+\.\d{3}")
FILE = re.compile(r"(\d+) /sdcard/Android/data/com\.dragon\.read/files/update/([^/]+)")
LOG = re.compile(r"^\s*(\d+\.\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+([^:]+?)\s*:\s?(.*)$")
DISABLED_NOTICE = re.compile(r"\((notify|cancel)Notification\)notification is disable, id = (\d+)")
SECTIONS = {"Active", "Finalized", "Historical", "Legacy"}


def polls(path):
    rows = []
    for line in path.read_text().splitlines():
        if STAMP.fullmatch(line):
            stamp = Decimal(line)
            if rows and stamp <= rows[-1][0]:
                raise ValueError("device clock did not advance between samples")
            rows.append((stamp, {}))
        else:
            entry = FILE.fullmatch(line)
            if not rows or not entry:
                raise ValueError("invalid directory sample")
            rows[-1][1][entry[2]] = int(entry[1])
    if not rows:
        raise ValueError("empty directory trace")
    return rows


def process_log_rows(path):
    for line in path.read_text(encoding="utf8", errors="replace").splitlines():
        match = LOG.match(line)
        if match:
            yield Decimal(match[1]), int(match[2]), match[3].strip(), match[4]


def log_rows(path):
    return [(t, tag, msg) for t, _, tag, msg in process_log_rows(path)]


def sessions(path):
    result = {}
    group = None
    for line in path.read_text(encoding="utf8").splitlines():
        if line.endswith(" install sessions:"):
            group = line.split()[0]
            if group in result:
                raise ValueError("duplicate package session section")
            result[group] = []
        elif match := re.fullmatch(r"  (?:(Active|Finalized|Historical|Legacy) )?Session (\d+):", line):
            if group is None or (match[1] and match[1] != group):
                raise ValueError("session appears outside its package session section")
            result[group].append(int(match[2]))
    if set(result) != SECTIONS:
        raise ValueError("incomplete package session listing")
    return {section: sorted(ids) for section, ids in result.items()}


def marker_time(rows, name):
    times = [t for t, tag, msg in rows if tag == "UpdateWindow" and msg == name]
    if len(times) != 1:
        raise ValueError("expected one capture marker: " + name)
    return times[0]


def directory_events(path):
    changes = []
    controls = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.startswith(("start_time ", "end_time ")):
            continue
        fields = line.strip().split("\t")
        if len(fields) != 3 or "o" in fields[0]:
            raise ValueError("incomplete directory event or queue overflow")
        mask, folder, name = fields
        if folder == "/sdcard/Android/data/com.dragon.read/files/update":
            changes.append({"mask": mask, "file": name})
        elif re.fullmatch(r"/sdcard/Download/update-control\.[\w-]+", folder):
            controls.append((mask, name))
        else:
            raise ValueError("unexpected directory event source")
    if controls.count(("n", "start")) < 2 or ("d", "stop") not in controls or ("d", "start") not in controls:
        raise ValueError("missing directory monitor controls")
    return changes


def verify(folder):
    trial = json.loads((folder / "trial.json").read_bytes())
    batch = [""]
    if (folder / "system_continued.log").exists():
        batch.append("_continued")
    system = [log_rows(folder / ("system" + suffix + ".log")) for suffix in batch]
    poll_segments = [polls(folder / ("poll" + suffix + ".txt")) for suffix in batch]
    first_marker = next(msg for _, tag, msg in system[0] if tag == "UpdateWindow" and msg.endswith("_begin"))
    start = marker_time(system[0], first_marker)
    last_marker = trial["marker"]
    cutover = None
    if len(batch) > 1:
        handoff = last_marker + "_begin"
        cutover = marker_time(system[-1], handoff)
        if marker_time(system[0], handoff) != cutover:
            raise ValueError("system log segments do not overlap")
        if poll_segments[0][-1][0] < poll_segments[-1][0][0]:
            raise ValueError("directory samples did not overlap at handoff")
    elif first_marker != last_marker + "_begin":
        raise ValueError("first marker differs from trial")
    end = marker_time(system[-1], last_marker + "_end")
    control = marker_time(system[-1], last_marker + "_control")
    if not start < end < control:
        raise ValueError("invalid observation window")

    events = sorted(set(row for segment in system for row in segment))
    activity_tags = {"wm_create_activity", "wm_resume_activity", "ActivityTaskManager"}
    def launched(tag, msg):
        return tag in activity_tags and (tag != "ActivityTaskManager" or "START u" in msg)
    if not any(end < t < control and launched(tag, msg) and "com.android.settings/" in msg
               for t, tag, msg in events):
        raise ValueError("settings activity control missing from system log")
    rows = sorted((row for part in poll_segments for row in part), key=lambda row: row[0])
    if rows[0][0] < start or rows[-1][0] > end:
        raise ValueError("directory sampling falls outside marked window")
    max_gap = max(b[0] - a[0] for a, b in zip(rows, rows[1:]))
    files = [(t, name, size) for t, sizes in rows for name, size in sizes.items()]
    if not files:
        raise ValueError("no download observed")
    last_file = max(t for t, _, _ in files)
    first_empty = next(t for t, sizes in rows if t > last_file and not sizes)
    if rows[-1][0] - first_empty < 15:
        raise ValueError("missing post-removal observation interval")
    before = sessions(folder / "installs_before.txt")
    after = sessions(folder / "installs_after.txt")
    launched_in_window = [(tag, msg) for t, tag, msg in events if start <= t <= end and launched(tag, msg)]
    errors = set()
    parser_times = set()
    last_parse_by_pid = {}
    notices = []
    sign_errors = []
    diagnostics = ("signature not match", "md5 not match", "downloaded file not exist", "ERR_TTNET_APP_TIMED_OUT")
    for suffix in batch:
        for t, pid, tag, msg in process_log_rows(folder / ("app" + suffix + ".log")):
            if start <= t <= end:
                if tag == "PackageParser" and "/files/update/update.apk.part " in msg:
                    parser_times.add(t)
                    last_parse_by_pid[pid] = max(t, last_parse_by_pid.get(pid, t))
                # Select one recording of the overlap, preserving same-millisecond entries.
                if tag == "UpdateHelper" and (cutover is None or (t >= cutover) == (suffix == "_continued")):
                    if notice := DISABLED_NOTICE.fullmatch(msg):
                        notices.append((t, pid, notice[1], int(notice[2])))
                    elif msg == "sign check error":
                        sign_errors.append((t, pid))
                for term in diagnostics:
                    if term.casefold() in msg.casefold():
                        errors.add((t, tag, term))
    result = {
        "window_seconds": float(end - start),
        "max_sample_gap_seconds": float(max_gap),
        "sample_gap_over_five_seconds": max_gap > 5,
        "empty_directory_seconds": float(rows[-1][0] - first_empty),
        "max_bytes_by_name": {name: max(n for _, f, n in files if f == name) for name in sorted({f for _, f, _ in files})},
        "activity_launch_or_resume_records": len(launched_in_window),
        "installer_activity_records": sum("packageinstaller" in msg.lower() for _, msg in launched_in_window),
        "candidate_parser_seconds": [float(t - start) for t in sorted(parser_times)],
        "sign_check_errors_after_parse": [
            {"pid": pid, "ms_after_parse": int((t - last_parse_by_pid[pid]) * 1000)}
            for t, pid in sorted(sign_errors) if pid in last_parse_by_pid and t >= last_parse_by_pid[pid]
        ],
        "disabled_notifications_after_parse": [
            {"pid": pid, "ms_after_parse": int((t - last_parse_by_pid[pid]) * 1000),
             "operation": operation, "id": number}
            for t, pid, operation, number in sorted(notices, key=lambda row: row[0])
            if pid in last_parse_by_pid and t > last_parse_by_pid[pid]
        ],
        "session_ids_equal_by_section": before == after,
        "sessions_before": {group: len(ids) for group, ids in before.items()},
        "sessions_after": {group: len(ids) for group, ids in after.items()},
        "app_diagnostic_hits": [{"seconds": float(t - start), "tag": tag, "text": text}
                                for t, tag, text in sorted(errors)],
        "chapter_warning_restored": trial["chapter_warning_restored"],
        "installed_sha256": trial["installed_sha256"],
    }
    digest_file = folder / "file_digest.txt"
    if digest_file.exists():
        match = re.fullmatch(r"fd=([34])\s+([0-9a-f]{64})\s+-\s*", digest_file.read_text(encoding="ascii"))
        if not match:
            raise ValueError("incomplete device digest")
        result["digest_source"] = "update.apk.part" if match[1] == "4" else "update.apk.part.tp"
        result["download_sha256"] = match[2]
        result["matches_prior_candidate"] = match[2] == "c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236"
    event_file = folder / "dir_events.txt"
    if event_file.exists():
        result["update_directory_events"] = directory_events(event_file)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(verify(parser.parse_args().folder), indent=2))
