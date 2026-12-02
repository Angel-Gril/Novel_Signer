"""Count complete same-thread manifest warning sequences in a timed completion call."""
import argparse
import json
from pathlib import Path

from verify_reader_archive_parser_calls import log_rows, microseconds, warning


LINES = {"7.2.5.32": (22, 74, 1299), "7.4.7.32": (17, 69, 840)}
PATH = r"/(?:storage/emulated/0|sdcard)/Android/data/local\.reader\.certprobe/files/update/update\.apk\.part"


def summarize(hits, numbers):
    groups = 0
    for i in range(2, len(hits)):
        first, second, third = hits[i - 2:i + 1]
        if (first and second and third and (first[0], second[0], third[0]) == numbers
                and second[1] == third[1]):
            groups += 1
    return {"complete_groups": groups, "unmatched_rows": len(hits) - 3 * groups}


def verify(receipt, log):
    lines = receipt.read_text(encoding="utf8").strip().splitlines()
    prefix = "INSTRUMENTATION_RESULT: result="
    if len(lines) != 2 or not lines[0].startswith(prefix) or lines[1] != "INSTRUMENTATION_CODE: -1":
        raise ValueError("incomplete instrumentation receipt")
    data = json.loads(lines[0][len(prefix):])
    call = data["completion"]
    if (data["context"] != "local.reader.certprobe" or data["source"] != "update.apk.part"
            or data["target"] != "update.apk" or call["query_package"] != "com.dragon.read"):
        raise ValueError("wrong control context or path")
    window = call["direct_window"]
    start, end = window["begin_ms"] * 1000, window["end_ms"] * 1000
    elapsed = window["elapsed_ns"]
    if start + 1000 >= end or elapsed <= 0 or abs((end - start) * 1000 - elapsed) > 2000000:
        raise ValueError("ambiguous wall clock interval")
    numbers = LINES[call["candidate_version"]]
    pre, inside = [], []
    edge = 0
    for ts, pid, tid, tag, msg in log_rows(log):
        if (int(pid) != data["pid"] or int(tid) != (window["tid"] & 0xffff) or tag != "PackageParser"):
            continue
        stamp = microseconds(ts)
        hit = warning(msg, PATH, numbers)
        if stamp < start:
            pre.append(hit)
        elif start + 1000 <= stamp < end:
            inside.append(hit)
        elif stamp < end + 1000:
            edge += 1
    return {"before": summarize(pre, numbers), "during": summarize(inside, numbers),
            "boundary_rows": edge}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.receipt, args.log)))
