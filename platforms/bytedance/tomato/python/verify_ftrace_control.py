"""Summarize the cloud phone's shell ftrace control (perfetto==0.16.0)."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    for folder in parser.parse_args().folders:
        print(json.dumps(summarize(folder)))
