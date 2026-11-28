"""Locate an ordered sequence in one saved Android threadtime capture.

Anchor the search at a numbered am_proc_start line. Event selectors are exact
TAG=MESSAGE pairs in file order. Use an unfiltered capture containing Activity
Manager lifecycle events. The result describes the supplied log lines only.
"""

import argparse
import json
import re
from pathlib import Path


THREADTIME = re.compile(
    r"\s*\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+"
    r"(\d+)\s+(\d+)\s+[VDIWEFS]\s+([^\s:]+)\s*: (.*)"
)


def process_event(tag, message):
    if tag not in ("am_proc_start", "am_proc_died"):
        return None
    if message.startswith("[") and message.endswith("]"):
        fields = message[1:-1].split(",")
        name_index = 3 if tag == "am_proc_start" else 2
        if (len(fields) > name_index and fields[1].isascii()
                and fields[1].isdecimal() and fields[name_index]):
            return int(fields[1]), fields[name_index]
    raise ValueError("malformed process lifecycle event")


def find_sequence(lines, process, start_line, tid, events):
    if start_line < 1 or (tid is not None and tid < 1):
        raise ValueError("line and thread numbers must be positive")
    selectors = []
    for event in events:
        tag, separator, message = event.partition("=")
        if not separator or not re.fullmatch(r"[^\s:=]+", tag):
            raise ValueError("expected events in TAG=MESSAGE format")
        selectors.append((tag, message))
    if not selectors:
        raise ValueError("expected at least one event")

    pid = None
    found = []
    for number, line in enumerate(lines, 1):
        if number < start_line:
            continue
        record = THREADTIME.fullmatch(line.rstrip("\r\n"))
        if number == start_line:
            if record and record[3] == "am_proc_start":
                pid, name = process_event(record[3], record[4])
                if name == process and pid > 0:
                    tid = pid if tid is None else tid
                    continue
            raise ValueError("start line does not identify the requested process")
        if not record:
            continue
        tag, message = record[3], record[4]
        lifecycle = process_event(tag, message)
        if lifecycle and lifecycle[0] == pid:
            raise ValueError(f"process lifetime ended before the full sequence at line {number}")
        if int(record[1]) != pid or int(record[2]) != tid:
            continue
        event = (tag, message)
        if event == selectors[len(found)]:
            found.append(number)
            if len(found) == len(selectors):
                return dict(start_line=start_line, pid=pid, tid=tid, event_lines=found)
        elif event in selectors:
            raise ValueError(f"requested event appeared out of order at line {number}")
    if pid is None:
        raise ValueError("start line is outside the capture")
    raise ValueError(f"capture ended after {len(found)} of {len(selectors)} requested events")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="UTF-8 logcat -v threadtime output")
    parser.add_argument("--process", required=True, help="exact Android process name")
    parser.add_argument("--start-line", type=int, required=True, help="1-based am_proc_start line")
    parser.add_argument("--tid", type=int, help="thread ID (defaults to the main thread)")
    parser.add_argument("--event", action="append", required=True, metavar="TAG=MESSAGE")
    args = parser.parse_args()
    try:
        with args.capture.open(encoding="utf-8-sig") as capture:
            result = find_sequence(capture, args.process, args.start_line, args.tid, args.event)
    except (OSError, ValueError) as error:
        parser.exit(1, f"UNVERIFIED: {error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
