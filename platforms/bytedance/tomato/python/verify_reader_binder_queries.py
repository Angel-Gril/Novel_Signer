"""Check visibility of the API 33 package-query control in a Perfetto capture."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re


def query_windows(receipt):
    lines = receipt.splitlines()
    if len(lines) != 4 or not re.fullmatch(r"tid=[1-9]\d*", lines[0]):
        raise ValueError("expected one thread and three query windows")
    windows = []
    for line in lines[1:]:
        match = re.fullmatch(r"query=(\d+),(\d+)", line)
        if not match:
            raise ValueError("malformed package query interval")
        begin, end = map(int, match.groups())
        if begin >= end or (windows and windows[-1][1] >= begin):
            raise ValueError("invalid or overlapping query intervals")
        windows.append((begin, end))
    return int(lines[0][4:]), windows


def summarize(trace, receipt):
    tid, windows = query_windows(receipt["receipt"])
    counts = Counter()
    cpus = set()
    first = last = None
    markers = []
    matched = [0] * len(windows)
    for packet in trace.packet:
        for row in packet.android_log.events:
            if row.tag == "BinderQueryControl" and row.message in (
                receipt["label"] + "_begin", receipt["label"] + "_end"
            ):
                markers.append(row.message)
        bundle = packet.ftrace_events
        if bundle.lost_events:
            raise ValueError("ftrace reported lost events")
        for event in bundle.event:
            if event.HasField("binder_transaction"):
                kind = "send"
            elif event.HasField("binder_transaction_received"):
                kind = "receive"
            else:
                continue
            if bundle.ftrace_clock != 0:
                raise ValueError("expected default boot-time trace clock")
            counts[kind] += 1
            cpus.add(bundle.cpu)
            stamp = event.timestamp
            first = stamp if first is None else min(first, stamp)
            last = stamp if last is None else max(last, stamp)
            if (kind == "send" and event.pid == tid and not event.binder_transaction.reply
                    and event.binder_transaction.to_proc == receipt["server"]):
                for i, (begin, end) in enumerate(windows):
                    if begin <= stamp <= end:
                        matched[i] += 1
    begin_marker, end_marker = (receipt["label"] + suffix for suffix in ("_begin", "_end"))
    if markers not in ([begin_marker], [end_marker], [begin_marker, end_marker]):
        raise ValueError("missing, repeated or out-of-order control markers")
    if not counts["send"] or not counts["receive"] or not first <= windows[0][0] < windows[-1][1] <= last:
        raise ValueError("package queries outside recorded Binder activity")
    return {"sent": counts["send"], "received": counts["receive"], "cpus": sorted(cpus),
            "query_thread_sends_to_system_server": matched,
            "begin_marker": begin_marker in markers, "end_marker": end_marker in markers}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("phase", choices=("control", "update", "tail"))
    args = parser.parse_args()
    from perfetto.protos.perfetto.trace import perfetto_trace_pb2 as pb
    receipt_name = "tail-control.json" if args.phase == "tail" else args.phase + ".json"
    receipt = json.loads((args.folder / receipt_name).read_text(encoding="utf8"))
    raw = (args.folder / (args.phase + ".pftrace")).read_bytes()
    if hashlib.sha256(raw).hexdigest() != receipt["sha256"]:
        raise ValueError("trace digest mismatch")
    print(json.dumps(summarize(pb.Trace.FromString(raw), receipt)))


if __name__ == "__main__":
    main()
