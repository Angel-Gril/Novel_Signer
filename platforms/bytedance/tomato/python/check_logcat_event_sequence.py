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
    r"\s*(?P<timestamp>\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+[VDIWEFS]\s+(?P<tag>[^\s:]+)\s*: (?P<message>.*)"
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


def find_sequence(lines, process, start_line, tid, events, *, timestamps=False):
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
    event_times = []
    for number, line in enumerate(lines, 1):
        if number < start_line:
            continue
        record = THREADTIME.fullmatch(line.rstrip("\r\n"))
        if number == start_line:
            if record and record["tag"] == "am_proc_start":
                pid, name = process_event(record["tag"], record["message"])
                if name == process and pid > 0:
                    tid = pid if tid is None else tid
                    start_time = record["timestamp"]
                    continue
            raise ValueError("start line does not identify the requested process")
        if not record:
            continue
        tag, message = record["tag"], record["message"]
        lifecycle = process_event(tag, message)
        if lifecycle and lifecycle[0] == pid:
            raise ValueError(f"process lifetime ended before the full sequence at line {number}")
        if int(record["pid"]) != pid or int(record["tid"]) != tid:
            continue
        event = (tag, message)
        if event == selectors[len(found)]:
            found.append(number)
            if timestamps:
                event_times.append(record["timestamp"])
            if len(found) == len(selectors):
                result = dict(start_line=start_line, pid=pid, tid=tid, event_lines=found)
                if timestamps:
                    result.update(start_timestamp=start_time, event_timestamps=event_times)
                return result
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
    parser.add_argument("--timestamps", action="store_true", help="include logcat timestamps for the start and matched events")
    parser.add_argument("--event", action="append", required=True, metavar="TAG=MESSAGE")
    args = parser.parse_args()
    try:
        with args.capture.open(encoding="utf-8-sig") as capture:
            result = find_sequence(capture, args.process, args.start_line, args.tid, args.event,
                                   timestamps=args.timestamps)
    except (OSError, ValueError) as error:
        parser.exit(1, f"UNVERIFIED: {error}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
