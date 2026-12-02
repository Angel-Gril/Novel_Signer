"""Check a reader process log against the independent update notification and parser logs."""

import argparse
from collections import Counter
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import FAILURE, READER_PATH, log_rows, microseconds, warning


ROW = re.compile(r"\s*(\d+\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+(.+?)\s*:\s?(.*)")
TERMS = ("sign check error", " is not a file.", "wrong_apk", "fail_reason_download",
         "test_invitation_download", "ApplogService not prepared!")
DELAYED = re.compile(r"\u3010LogDelayed->(\d{4}-\d{2}-\d{2} (?:0[1-9]|1[0-2]):\d{2}:\d{2}:\d{3})\u3011sign check error")


def delayed_origin_matches(text, offset, last_parse, notice, emitted):
    match = DELAYED.fullmatch(text)
    if not match:
        return False
    try:
        morning = datetime.strptime(match[1] + offset, "%Y-%m-%d %I:%M:%S:%f%z")
    except ValueError:
        return False
    # The date has no AM/PM, and its final three digits identify an entire millisecond.
    for hours in (0, 12):
        local = morning + timedelta(hours=hours)
        origin = int(local.timestamp()) * 1_000_000 + local.microsecond
        if last_parse <= origin and origin + 999 <= notice and origin <= emitted:
            return True
    return False


def verify(folder, reference, delayed_errors=False):
    meta = json.loads((folder / "record.json").read_bytes())
    win = json.loads((reference / "window.json").read_bytes())
    pid = int(meta["pid"])
    if (meta["capture"] != reference.name or pid <= 0
            or {int(x) for x in (meta["after_pid"], win["pid"], win["after_pid"])} != {pid}
            or not (int(meta["ticks"]) == int(meta["after_ticks"]) > 0)):
        raise ValueError("different run or reader process")
    begin, end = map(microseconds, (win["begin"], win["end"]))
    raw = (folder / "rows").read_bytes()
    if hashlib.sha256(raw).hexdigest() != meta["sha256"] or (folder / "err").stat().st_size:
        raise ValueError("process capture digest mismatch or nonempty stderr")

    def selected(row):
        ts, proc, _, tag, msg = row
        return (int(proc) == pid and begin <= microseconds(ts) <= end
                and ((tag == "UpdateHelper" and msg == FAILURE)
                     or (tag == "PackageParser" and warning(msg, READER_PATH)
                         and re.search(READER_PATH, msg))))

    anchors = Counter(row for name in ("main.log", "system.log") for row in log_rows(reference / name)
                      if selected(row))
    failures = [row for row in anchors.elements() if row[3] == "UpdateHelper"]
    parses = [row for row in anchors.elements() if row[3] == "PackageParser"]
    if len(failures) != 1 or not parses:
        raise ValueError("independent capture lacks a unique failure and archive warnings")
    notice = microseconds(failures[0][0])
    last_parse = max(microseconds(row[0]) for row in parses)
    delay = notice - last_parse
    if delay < 0:
        raise ValueError("archive warning follows failure notification")

    matched = Counter()
    term_counts = Counter()
    total = 0
    if delayed_errors:
        offset = meta.get("offset_before", "")
        if not re.fullmatch(r"[+-](?:[01]\d|2[0-3])[0-5]\d", offset) or offset != meta.get("offset_after"):
            raise ValueError("missing or inconsistent device UTC offset")
        capture_end = microseconds(meta["capture_end"])
        if capture_end - end < 30_000_000 or not 0 <= capture_end - begin < 12 * 3600_000_000:
            raise ValueError("missing extended observation or ambiguous half-day")
        parser_tids = {row[2] for row in parses if microseconds(row[0]) == last_parse}
        main_tid = int(failures[0][2])
        if main_tid not in (pid, pid & 0xffff) or str(main_tid) in parser_tids:
            raise ValueError("failure and parser anchors do not identify separate main and parsing threads")
        plain = delayed = tail_rows = 0
    for line in raw.decode("utf8", errors="replace").splitlines():
        m = ROW.fullmatch(line)
        if not m:
            if any(term in line for term in TERMS) or re.match(r"\s*\d+\.\d+\s+", line):
                raise ValueError("cannot attribute log entry")
            continue
        ts, proc, tid, level, tag, msg = m.groups()
        if int(proc) != pid:
            raise ValueError("unexpected process in PID-filtered log")
        stamp = microseconds(ts)
        if begin <= stamp <= end:
            total += 1
            key = (ts, proc, tid, tag, msg)
            if key in anchors:
                matched[key] += 1
            term_counts.update(term for term in TERMS if term in msg)
        if delayed_errors and last_parse <= stamp <= capture_end:
            tail_rows += stamp > end
            if level == "E" and tag == "UpdateHelper":
                if msg == "sign check error" and tid in parser_tids and stamp <= notice:
                    plain += 1
                if delayed_origin_matches(msg, offset, last_parse, notice, stamp):
                    delayed += 1
    if matched != anchors:
        raise ValueError("process log and independent captures disagree on shared events")
    result = {"process_log_rows": total, "matched_archive_warnings": len(parses),
              "last_warning_to_failure_us": delay,
              "lines_with_term": {term: term_counts[term] for term in TERMS}}
    if delayed_errors:
        result.update(extra_observation_us=capture_end - end, extra_process_log_rows=tail_rows,
                      exact_parser_tid_signature_errors=plain, time_matched_delayed_signature_errors=delayed)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delayed-errors", action="store_true")
    parser.add_argument("folder", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.folder, args.reference, args.delayed_errors), indent=2))
