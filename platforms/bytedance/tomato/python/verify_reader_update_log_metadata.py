"""Check a split logcat capture and the sampled size of the reader's default log."""
import argparse
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import FAILURE, READER_PATH, log_rows, microseconds, warning


def verify(folder):
    trial = json.loads((folder / "trial.json").read_bytes())
    capture = trial["update_capture"]
    if not re.fullmatch(r"reader_thread_capture_\d{8}_\d{6}", capture):
        raise ValueError("invalid update directory")
    companion = folder.parent / capture
    window = json.loads((companion / "window.json").read_bytes())
    pid = int(trial["pid"])
    if (pid != int(trial["after_pid"]) or pid != int(window["pid"]) or pid != int(window["after_pid"])
            or trial["identity"] != trial["after_identity"] or not trial["home_restored"]):
        raise ValueError("reader identity or return to home not confirmed")
    begin, end = (microseconds(window[k]) for k in ("begin", "end"))
    idle_begin, idle_end = (microseconds(trial[k]) for k in ("idle_begin", "idle_end"))
    main = list(log_rows(folder / "main.log"))
    marks = [[microseconds(ts) for ts, _, _, tag, msg in main
              if tag == "ReaderDiagWindow" and msg == trial["marker_" + edge]] for edge in ("begin", "end")]
    if not all(marks) or not max(marks[0]) < idle_begin < idle_end < begin < end < min(marks[1]):
        raise ValueError("capture markers do not bracket update")

    def notices(rows):
        return [(microseconds(ts), int(tid)) for ts, p, tid, tag, msg in rows if int(p) == pid
                and begin <= microseconds(ts) <= end and tag == "UpdateHelper" and msg == FAILURE]

    observed = notices(main)
    if len(observed) != 1 or observed != notices(log_rows(companion / "main.log")):
        raise ValueError("failure notice missing or different in paired captures")
    failed, _ = observed[0]
    parsed = [microseconds(ts) for ts, p, _, tag, msg in log_rows(folder / "system.log")
              if int(p) == pid and begin <= microseconds(ts) < failed and tag == "PackageParser"
              and (hit := warning(msg, READER_PATH)) and hit[0] == 840]
    if not parsed or (folder / "err").stat().st_size:
        raise ValueError("candidate parsing or metadata collection not confirmed")
    messages = [msg for ts, p, _, tag, msg in main if int(p) == pid and begin <= microseconds(ts) <= end
                and tag in {"UpdateHelper", "ApplogServiceImpl", "ApplogService"}]
    needles = ["sign check error", " is not a file.", "ApplogService not prepared!"]
    samples = []
    identities = set()
    for row in (folder / "metadata").read_text(encoding="ascii").splitlines():
        a, b, dev, ino, owner, mode, size, mtime = row.split()
        a, b = microseconds(a), microseconds(b)
        if (a > b or (samples and a < samples[-1][1]) or int(size) < 0 or int(mtime) < 0
                or int(owner) != trial["identity"]["uid"] or mode != "600"):
            raise ValueError("invalid sample interval, metadata, or owner")
        identities.add((dev, ino))
        samples.append((a, b, int(size)))
    if len(identities) != 1 or samples[0][1] >= idle_begin or samples[-1][0] <= end:
        raise ValueError("log file changed or sampling window incomplete")
    idle = [size for a, b, size in samples if idle_begin <= a <= b <= idle_end]
    if len(idle) < 2:
        raise ValueError("insufficient idle samples")
    changes = [(left, right) for left, right in zip(samples, samples[1:]) if left[2] != right[2]]
    if any(left[0] <= failed <= right[1] for left, right in changes):
        raise ValueError("size change overlaps notification time")
    left, right = next(((x, y) for x, y in changes if x[0] > failed), (None, None))
    if left is None or right[2] <= left[2]:
        raise ValueError("no subsequent sampled growth")
    return {"samples": len(samples), "idle_size_range_bytes": max(idle) - min(idle),
            "last_parse_to_notice_us": failed - max(parsed), "message_matches": {
                s: sum(s in msg for msg in messages) for s in needles},
            "next_sampled_growth_bytes": right[2] - left[2],
            "growth_interval_after_notice_us": [left[0] - failed - 1, right[1] - failed + 1]}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    print(json.dumps(verify(cli.parse_args().folder), indent=2))
