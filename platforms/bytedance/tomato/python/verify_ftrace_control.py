"""Summarize the cloud phone's shell ftrace control (perfetto==0.16.0)."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

from perfetto.protos.perfetto.trace import perfetto_trace_pb2 as pb


def summarize(folder):
    record = json.loads((folder / "control.json").read_bytes())
    raw = (folder / "control.pftrace").read_bytes()
    if hashlib.sha256(raw).hexdigest() != record["sha256"]:
        raise ValueError("trace differs from device digest")
    trace = pb.Trace.FromString(raw)
    snapshots = [p.trace_stats for p in trace.packet if p.HasField("trace_stats")]
    if not snapshots or not snapshots[-1].buffer_stats:
        raise ValueError("missing final buffer statistics")
    stats = snapshots[-1]
    if any(b.chunks_overwritten for b in stats.buffer_stats):
        raise ValueError("ring buffer overwrote trace data")
    during = record["during"]
    switch_enabled = during["switch_enabled"] == "1"
    context_switches = int(during["voluntary_after"]) - int(during["voluntary_before"])
    if (record["before"] != record["after"] or record["before"]["tracing_on"] != "0"
            or during["tracing_on"] != "1" or during.get("markers") != "1"
            or (during["write_begin"], during["write_end"]) != ("0", "0") or context_switches <= 0):
        raise ValueError("control did not run or tracefs state was not restored")
    config, = [p.trace_config for p in trace.packet if p.HasField("trace_config")]
    source, = [s.config for s in config.data_sources if s.config.name == "linux.ftrace"]
    requested = set(source.ftrace_config.ftrace_events)
    if "ftrace/print" not in requested or ("sched/sched_switch" in requested) != switch_enabled:
        raise ValueError("configured events differ from the tracefs control")

    label = record["name"]
    marks = [e for p in trace.packet for e in p.android_log.events
             if e.tag == "FtraceControl" and e.message.startswith(label + "-")]
    if [e.message for e in marks] != [label + "-begin", label + "-end"]:
        raise ValueError("missing or repeated control markers")
    begin, end = [e.timestamp for e in marks]
    if end <= begin:
        raise ValueError("invalid control marker times")
    offsets = []
    switches = []
    switches_by_cpu = Counter()
    idle_names_by_cpu = {}
    named_prints = 0
    read_cpus = set()
    pid = int(during["pid"])
    for packet in trace.packet:
        if packet.HasField("clock_snapshot"):
            clocks = {c.clock_id: c.timestamp for c in packet.clock_snapshot.clocks}
            if 1 in clocks and 6 in clocks:
                offsets.append(clocks[1] - clocks[6])
        read_cpus.update(c.cpu for c in packet.ftrace_stats.cpu_stats)
        if packet.ftrace_events.HasField("compact_sched"):
            raise ValueError("this control expects uncompressed scheduler events")
        for event in packet.ftrace_events.event:
            if event.HasField("print") and label in event.print.buf:
                named_prints += 1
            if event.HasField("sched_switch"):
                s = event.sched_switch
                switches.append((event.timestamp, pid in (s.prev_pid, s.next_pid)))
                cpu = packet.ftrace_events.cpu
                switches_by_cpu[cpu] += 1
                for tid, comm in ((s.prev_pid, s.prev_comm), (s.next_pid, s.next_comm)):
                    if tid == 0:
                        idle_names_by_cpu.setdefault(cpu, set()).add(comm)
    # Check membership per event. Equal totals at the clock-offset extremes
    # can hide different events entering and leaving the window.
    if not offsets or not read_cpus:
        raise ValueError("missing clock snapshots or ftrace CPU statistics")
    min_offset, max_offset = min(offsets), max(offsets)
    in_window = own_switches = 0
    for ts, own in switches:
        earliest, latest = ts + min_offset, ts + max_offset
        if latest < begin or earliest >= end:
            continue
        if earliest < begin or latest >= end:
            raise ValueError("clock uncertainty affects reported switch counts")
        in_window += 1
        own_switches += own
    if switch_enabled and not in_window:
        raise ValueError("no scheduling events in the control window")
    result = {"ftrace_stats_cpus": sorted(read_cpus), "shell_voluntary_switch_delta": context_switches,
              "window_duration_ns": end - begin, "clock_offset_span_ns": max_offset - min_offset,
              "sched_switches_by_cpu": dict(sorted(switches_by_cpu.items())),
              "idle_names_by_cpu": {cpu: sorted(names) for cpu, names in sorted(idle_names_by_cpu.items())},
              "named_ftrace_prints": named_prints, "all_sched_switches": len(switches),
              "window_sched_switches": in_window, "window_shell_switches": own_switches,
              "discarded_chunks": stats.chunks_discarded}
    if "allowed_cpus" in during:
        result.update(shell_allowed_cpus=during["allowed_cpus"],
                      shell_cpu_samples=[int(during["cpu_before"]), int(during["cpu_after"])])
    return result


def summarize_unlink(folder):
    record = json.loads((folder / "control.json").read_bytes())
    raw = (folder / "control.pftrace").read_bytes()
    if hashlib.sha256(raw).hexdigest() != record["sha256"]:
        raise ValueError("trace differs from device digest")
    trace = pb.Trace.FromString(raw)
    config, = [p.trace_config for p in trace.packet if p.HasField("trace_config")]
    ftrace, = [s.config.ftrace_config for s in config.data_sources if s.config.name == "linux.ftrace"]
    requested = list(ftrace.ftrace_events)
    unlink_events = {"ext4/ext4_unlink_enter", "ext4/ext4_unlink_exit",
                     "syscalls/sys_enter_unlinkat", "syscalls/sys_exit_unlinkat"}
    switch = "sched/sched_process_exit"
    if (set(requested) != unlink_events | {switch} or requested != record["events"]
            or record["before"] != ["0"] * len(requested) or record["after"] != record["before"]
            or record["during"] != ["1" if e == switch else "0" for e in requested]):
        raise ValueError("unexpected tracepoint configuration or state")
    failed = {e for p in trace.packet for e in p.ftrace_stats.failed_ftrace_events}
    if failed != unlink_events:
        raise ValueError("expected explicit failures for all four deletion tracepoints")
    stats = [p.trace_stats for p in trace.packet if p.HasField("trace_stats")]
    if not stats or not stats[-1].buffer_stats or any(b.chunks_overwritten or b.chunks_discarded for b in stats[-1].buffer_stats):
        raise ValueError("missing statistics or lost trace buffer data")
    marker = record["marker"]
    marks = [e for p in trace.packet for e in p.android_log.events if e.tag == "UnlinkControl"]
    begin = [e.timestamp for e in marks if e.message == "begin-" + marker]
    end = [e.timestamp for e in marks if e.message == "end-" + marker]
    if not begin or not end or max(begin) >= min(end):
        raise ValueError("missing or overlapping deletion control markers")
    tasks = {}
    for group in ("local", "shared"):
        sample = record["samples"][group]
        prefix = sample["thread_prefix"]
        if not re.fullmatch("[0-9a-f]{8}", prefix) or len(sample["receipts"]) != 3:
            raise ValueError("invalid thread control group")
        for index, line in enumerate(sample["receipts"]):
            name, pid, tid, dev, ino = line.split()
            if (name != f"ud{prefix}{index}" or name in tasks or int(tid) in tasks.values()
                    or min(map(int, (pid, tid, dev, ino))) <= 0):
                raise ValueError("invalid or duplicate deleting thread")
            tasks[name] = int(tid)
    events = [e for p in trace.packet for e in p.ftrace_events.event]
    if not events or any(not e.HasField("sched_process_exit") for e in events):
        raise ValueError("expected only process exits in this control")
    exits = [e.sched_process_exit for e in events]
    return {"confirmed_file_deletions": len(tasks), "exit_records_in_trace": len(exits),
            "exit_names_matched": sorted({e.comm for e in exits if e.comm in tasks}),
            "exit_tids_matched": sorted({e.pid for e in exits if e.pid in tasks.values()}),
            "failed_tracepoints": sorted(failed), "begin_markers": len(begin), "end_markers": len(end)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--unlink", action="store_true", help="verify the named-thread deletion control")
    args = parser.parse_args()
    for folder in args.folders:
        print(json.dumps(summarize_unlink(folder) if args.unlink else summarize(folder)))
