"""Match reader update log entries to bracketed task identities on the device."""
import argparse
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import FAILURE, READER_PATH, log_rows, microseconds, warning


def read_snapshots(path, pid):
    snapshots = []
    phases = {}
    tasks = None
    clock = -1
    for line in path.read_text(encoding="utf8").splitlines():
        head, tail = line.split(" ", 1)
        if head in ("ready", "transfer", "present", "absent", "begin", "end"):
            ts = microseconds(tail)
            if head == "begin" and tasks is None:
                begin, tasks = ts, {}
            elif head == "end" and tasks is not None:
                if pid not in tasks or tasks[pid][2] != "com.dragon.read":
                    raise ValueError("missing reader main task")
                snapshots.append((begin, ts, tasks))
                tasks = None
            elif head in ("ready", "transfer", "present", "absent") and tasks is None and head not in phases:
                phases[head] = ts
            else:
                raise ValueError("unexpected snapshot boundary")
        else:
            ts = microseconds(head)
            tid, start, name = tail.split(" ", 2)
            tid, start = int(tid), int(start)
            if tasks is None or tid <= 0 or start <= 0 or tid in tasks or not name:
                raise ValueError("invalid task")
            tasks[tid] = (ts, start, name)
        if ts < clock:
            raise ValueError("device clock moved backwards")
        clock = ts
    if (tasks is not None or list(phases) not in (["ready", "present", "absent"],
                                                  ["ready", "transfer", "present", "absent"])
            or not snapshots or snapshots[-1][0] < phases["absent"]
            or len({tasks[pid][1] for _, _, tasks in snapshots}) != 1):
        raise ValueError("incomplete capture or changed main process")
    return phases, snapshots


def task_for(snapshots, stamp, logged_tid):
    before = [s for s in snapshots if s[1] < stamp]
    after = [s for s in snapshots if s[0] > stamp]
    if not before or not after:
        raise ValueError("no snapshots bracketing log entry")
    left, right = before[-1], after[0]
    # The device log stores the low 16 bits. Reject aliases even if one candidate
    # occurred in only one snapshot, or appeared during a scan spanning the log.
    def matches(tasks):
        return {(tid, start) for tid, (_, start, _) in tasks.items() if tid & 0xffff == logged_tid}
    identities = matches(left[2])
    if len(identities) != 1 or identities != matches(right[2]):
        raise ValueError("ambiguous or changed task identity")
    (tid, _), = identities
    names = [left[2][tid][2]]
    for begin, end, tasks in snapshots:
        if begin <= stamp <= end:
            if matches(tasks) != identities:
                raise ValueError("ambiguous or changed task identity")
            names.append(tasks[tid][2])
    names.append(right[2][tid][2])
    return {"tid": tid, "names_observed": names, "same_name_in_brackets": len(set(names)) == 1}


def verify(folder):
    win = json.loads((folder / "window.json").read_bytes())
    pid = int(win["pid"])
    if pid != int(win["after_pid"]) or pid <= 0:
        raise ValueError("reader process changed")
    begin, end = map(microseconds, (win["begin"], win["end"]))
    phases, snapshots = read_snapshots(folder / "table", pid)
    unread = set()
    for line in (folder / "err").read_text(encoding="utf8").splitlines():
        match = re.search(r"/proc/(\d+)/task/(\d+)/stat.*No such file or directory", line)
        if not match or int(match[1]) != pid:
            raise ValueError("unexpected task collection error")
        unread.add(int(match[2]) & 0xffff)
    if not phases["ready"] <= begin < phases["present"] <= phases["absent"] < end:
        raise ValueError("update outside capture window")
    output = []
    for filename, label in (("system.log", "parse"), ("main.log", "failure_notice")):
        for ts, proc, tid, tag, msg in log_rows(folder / filename):
            stamp = microseconds(ts)
            if int(proc) != pid or not begin <= stamp <= end:
                continue
            hit = warning(msg, READER_PATH) if tag == "PackageParser" else None
            if ((label == "parse" and hit and hit[0] == 840)
                    or (label == "failure_notice" and tag == "UpdateHelper" and msg == FAILURE)):
                if int(tid) in unread:
                    raise ValueError("could not read a task with the matching log TID")
                output.append({"event": label, "us": stamp, **task_for(snapshots, stamp, int(tid))})
    if not any(x["event"] == "parse" for x in output):
        raise ValueError("missing reader candidate warning")
    return sorted(output, key=lambda row: row["us"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(verify(parser.parse_args().folder), indent=2))
