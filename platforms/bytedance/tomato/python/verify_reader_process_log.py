"""Check a reader process log against the independent update notification and parser logs."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import FAILURE, READER_PATH, log_rows, microseconds, warning


ROW = re.compile(r"\s*(\d+\.\d+)\s+(\d+)\s+(\d+)\s+[VDIWEF]\s+(.+?)\s*:\s?(.*)")
TERMS = ("sign check error", " is not a file.", "wrong_apk", "fail_reason_download",
         "test_invitation_download", "ApplogService not prepared!")


def verify(folder, reference):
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
    delay = microseconds(failures[0][0]) - max(microseconds(row[0]) for row in parses)
    if delay < 0:
        raise ValueError("archive warning follows failure notification")

    matched = Counter()
    term_counts = Counter()
    total = 0
    for line in raw.decode("utf8", errors="replace").splitlines():
        m = ROW.fullmatch(line)
        if not m:
            if any(term in line for term in TERMS) or re.match(r"\s*\d+\.\d+\s+", line):
                raise ValueError("cannot attribute log entry")
            continue
        ts, proc, _, _, msg = m.groups()
        if int(proc) != pid:
            raise ValueError("unexpected process in PID-filtered log")
        if begin <= microseconds(ts) <= end:
            total += 1
            if m.groups() in anchors:
                matched[m.groups()] += 1
            term_counts.update(term for term in TERMS if term in msg)
    if matched != anchors:
        raise ValueError("process log and independent captures disagree on shared events")
    return {"process_log_rows": total, "matched_archive_warnings": len(parses),
            "last_warning_to_failure_us": delay,
            "lines_with_term": {term: term_counts[term] for term in TERMS}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("reference", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.folder, args.reference), indent=2))
