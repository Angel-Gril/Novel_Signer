"""Compare the Android notification record with observations of the temporary update APK."""
import argparse
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import READER_PATH, log_rows, microseconds, warning


PACKAGE = "com.dragon.read"
PROGRESS, FAILURE = 2131832596, 2131832594


def marked_rows(path, marker):
    rows = [(microseconds(ts), int(pid), int(tid), tag, msg) for ts, pid, tid, tag, msg in log_rows(path)]
    if not re.fullmatch(r"ReaderUpdate_[0-9a-f]{32}", marker):
        raise ValueError("invalid marker")
    begin, end = ([t for t, _, _, tag, msg in rows if tag == "EnqueueControl" and msg == marker + suffix]
                  for suffix in ("_begin", "_end"))
    if not begin or not end or max(begin) >= min(end):
        raise ValueError("missing or overlapping markers")
    return rows, (max(begin) + 1, min(end))


def notice_created(folder, number, uid):
    lines = [s.strip() for s in (folder / f"notice_{number}.txt").read_text(encoding="utf8").splitlines()]
    headers = [s for s in lines if s.startswith("NotificationRecord(")]
    key = f"0|{PACKAGE}|{number}|null|{uid}"
    if (len(headers) != 1 or f"pkg={PACKAGE} user=UserHandle{{0}} id={number} tag=null " not in headers[0]
            or f" key={key}: Notification(channel=update_channel_01 " not in headers[0]
            or f"opPkg={PACKAGE}" not in lines or f"uid={uid} userId=0" not in lines):
        raise ValueError("wrong notification identity")
    content = "android.progressMax=Integer (100)" if number == PROGRESS else "android.text=String (下载更新失败)"
    times = [int(m[1]) for line in lines if (m := re.fullmatch(r"mCreationTimeMs=(\d+)", line))]
    if content not in lines or len(times) != 1:
        raise ValueError("missing notification text, scale or creation time")
    return times[0] * 1000


def summarize(folder):
    trial = json.loads((folder / "trial.json").read_bytes())
    identity = trial["identity_before"]
    if (identity != trial["identity_after"]
            or any(type(identity[k]) != int or identity[k] <= 0 for k in ("uid", "pid", "start_ticks"))):
        raise ValueError("reader process changed")
    uid, pid = identity["uid"], identity["pid"]
    if not trial["event_schema"].startswith("2750 notification_enqueue (uid|1|5),(pid|1|5),(pkg|3),(id|1|5),"):
        raise ValueError("unknown enqueue schema")
    notices, notice_window = marked_rows(folder / "notice.log", trial["marker"])
    parser, parse_window = marked_rows(folder / "parser.log", trial["marker"])
    begin, end = max(notice_window[0], parse_window[0]), min(notice_window[1], parse_window[1])
    progress, failure = [notice_created(folder, num, uid) for num in (PROGRESS, FAILURE)]
    if not begin <= progress < failure or failure + 1000 > end:
        raise ValueError("notification records outside capture")
    pattern = re.compile(r"\[(\d+),(\d+),com\.dragon\.read,(\d+),([^,]*),(\d+),(.*)")
    progress_rows = []
    failure_callers = set()
    for ts, writer, _, tag, msg in notices:
        if tag != "notification_enqueue" or not begin <= ts < end:
            continue
        match = pattern.match(msg)
        if match and int(match[3]) in (PROGRESS, FAILURE):
            who, caller, number = map(int, match.group(1, 2, 3))
            if (who != uid or caller == writer or caller <= 0 or match[4].lower() != "null" or match[5] != "0"
                    or not match[6].startswith("Notification(channel=update_channel_01 ")):
                raise ValueError("unexpected notification publisher")
            if number == PROGRESS:
                if caller != pid or not progress <= ts < failure:
                    raise ValueError("progress event inconsistent with reader or window")
                progress_rows.append(ts)
            else:
                failure_callers.add(caller)
    if not progress_rows:
        raise ValueError("no observed reader progress events")
    hits = [(ts, tid) for ts, who, tid, tag, msg in parser if begin <= ts < end and who == pid
            and tag == "PackageParser" and (hit := warning(msg, READER_PATH)) and hit[0] == 840]
    if not hits:
        raise ValueError("missing reader candidate parse")
    path = (folder / "path.txt").read_text(encoding="ascii")
    fields = re.fullmatch(r"\s*ready\s+first (\d+\.\d{6}) (\d+\.\d{6})\s+candidate (\d+)\s+"
                          r"absent (\d+\.\d{6}) (\d+\.\d{6})\s*", path)
    if not fields:
        raise ValueError("incomplete path capture")
    first, seen, last, absent = [microseconds(fields[i]) for i in (1, 2, 4, 5)]
    size = int(fields[3])
    if not (progress <= first <= seen <= last <= absent < end and size > 0):
        raise ValueError("invalid path observation window")
    final_parse = max(t for t, _ in hits)
    # All clocks use device epoch. Logcat/path samples are truncated to microseconds,
    # notification creation to milliseconds. The file checks occurred inside the path brackets.
    return {"progress_enqueues_from_reader": len(progress_rows), "failure_enqueue_pids_observed": sorted(failure_callers),
            "reader_line_840_warnings": len(hits), "parser_threads": len({tid for _, tid in hits}),
            "candidate_bytes": size,
            "failure_creation_minus_path_loss_us": [failure - (absent + 1), failure + 1000 - last],
            "failure_creation_minus_last_parse_us": [failure - (final_parse + 1), failure + 1000 - final_parse]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(summarize(parser.parse_args().folder), indent=2))
