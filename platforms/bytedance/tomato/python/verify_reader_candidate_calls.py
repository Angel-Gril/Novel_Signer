"""Attribute recorded candidate manifest warnings to marked control-app calls."""
import argparse
import json
from pathlib import Path
import re

from verify_reader_archive_parser_calls import log_rows, microseconds, warning


PACKAGE = "com.dragon.read"
CONTROL = "local.reader.certprobe"
CANDIDATE = r"/(?:storage/emulated/0|sdcard)/Android/data/local\.reader\.certprobe/files/candidate\.apk"
CERTIFICATES = {
    "7.2.5.32": "dad61dc4e25b467f7e723d36887f1dd740fa5c3d6ad1a70115ba54794d8df248",
    "7.4.7.32": "c6bbd352ee9ccfbdec729ba9260d5fd8a48ca163379ff2c0d741dd2ec2bfd0d9",
}
MARKERS = ["begin compare", "end compare", "begin package", "end package"]


def control_identity(result):
    lines = result.read_text(encoding="utf8").strip().splitlines()
    prefix = "INSTRUMENTATION_RESULT: result="
    if len(lines) != 2 or not lines[0].startswith(prefix) or lines[1] != "INSTRUMENTATION_CODE: -1":
        raise ValueError("instrumentation result incomplete")
    data = json.loads(lines[0][len(prefix):])
    installed = [CERTIFICATES["7.2.5.32"]]
    if (data["application"] != CONTROL or data["query_package"] != PACKAGE or data["before"] is not None
            or data["after"] != installed or data["android_installed"] != installed):
        raise ValueError("control context or installed certificate mismatch")
    base, candidate = data["archives"]
    for version, row in (("7.2.5.32", base), ("7.4.7.32", candidate)):
        cert = [CERTIFICATES[version]]
        if row["version"] != version or row["reader_archive"] != cert or row["android_archive"] != cert:
            raise ValueError("archive identity mismatch")
    if (base["reader_comparison"] is not True or candidate["reader_comparison"] is not False
            or candidate.get("diagnostic_package") != PACKAGE):
        raise ValueError("unexpected marked call result")
    pid, tid = data["pid"], data["marked_tid"]
    if any(type(value) is not int or value <= 0 for value in (pid, tid)):
        raise ValueError("invalid process or thread")
    return pid, tid


def verify(result):
    pid, tid = control_identity(result)
    markers = [(microseconds(t), int(thread), msg) for t, proc, thread, tag, msg
               in log_rows(result.with_name("main.log")) if int(proc) == pid and tag == "ReaderQueryControl"]
    if [msg for _, _, msg in markers] != MARKERS:
        raise ValueError("missing, repeated or unordered call markers")
    times = [t for t, _, _ in markers]
    # This device's logcat displays the low 16 bits of the instrumentation TID.
    threads = {thread for _, thread, _ in markers}
    if (len(threads) != 1 or threads.isdisjoint({tid, tid & 0xffff})
            or any(a >= b for a, b in zip(times, times[1:]))):
        raise ValueError("inconsistent marker thread or times")
    events = [(microseconds(t), warning(msg, CANDIDATE)) for t, proc, thread, tag, msg
              in log_rows(result.with_name("system.log"))
              if int(proc) == pid and int(thread) in threads and tag == "PackageParser"]
    durations = {}
    for name, begin, end in (("compare", times[0], times[1]), ("package", times[2], times[3])):
        rows = [(t, hit) for t, hit in events if begin <= t <= end]
        if (len(rows) != 3 or [hit and hit[0] for _, hit in rows] != [17, 69, 840]
                or rows[1][1][1] != rows[2][1][1]
                or not begin < rows[0][0] <= rows[1][0] <= rows[2][0] < end):
            raise ValueError(f"incomplete or ambiguous candidate warning group during {name}")
        durations[name + "_us"] = end - begin
    return durations


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path, help="instrumentation result alongside main.log and system.log")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.result)))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"{args.result.name}: {error}\n")
