"""Check chapter selection, Android logs, and SurfaceFlinger frames (perfetto==0.16.0)."""

import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from perfetto.protos.perfetto.trace import perfetto_trace_pb2 as pb

from reader_chapter_timeline import log_events
from verify_reader_book_pair import verify


def summarize(folder):
    trial, ui = verify(folder, "凡人修仙，炼气长生（叩问仙缘）", "第2章 三娃子之死", "7400646995532055065")
    raw = (folder / "chapter.pftrace").read_bytes()
    if hashlib.sha256(raw).hexdigest() != json.loads((folder / "trace_file.json").read_bytes())["sha256"]:
        raise ValueError("trace differs from device digest")
    trace = pb.Trace.FromString(raw)
    pid = int(trial["pid"])
    start = trial["action_ms"][0]
    end = trial["pages"][-1]["interval_ms"][1]
    marks = []
    selections = []
    code_mentions = []
    logs = Counter()
    offsets = []
    frames = []
    for packet in trace.packet:
        if packet.HasField("clock_snapshot"):
            clocks = {c.clock_id: c.timestamp for c in packet.clock_snapshot.clocks}
            if 1 in clocks and 6 in clocks:  # Android realtime and boottime, in ns.
                offsets.append(clocks[1] - clocks[6])
        for event in packet.android_log.events:
            ms = event.timestamp // 1_000_000
            if event.tag == "ReaderTraceCheck":
                marks.append((event.message, ms))
            if event.pid != pid or not start <= ms < end:
                continue
            logs[event.tag] += 1
            if event.tag == "ReRankManager" and re.search(
                    r"chapterIndex\s*=\s*1\b.*chapterId\s*=\s*7400646995532055065\b", event.message):
                selections.append(ms - start)
            if re.search(r"\b110\b|ILLEGAL_ACCESS", event.message):
                code_mentions.append(ms - start)
        frame = packet.frame_timeline_event.actual_surface_frame_start
        if frame.pid == pid and "com.dragon.read/com.dragon.read.reader.ui.ReaderActivity#" in frame.layer_name:
            if packet.timestamp_clock_id != 6:
                raise ValueError("unexpected frame clock")
            frames.append(packet.timestamp)
    if ([name for name, _ in marks] != ["chapter_before", "chapter_after"]
            or not marks[0][1] <= start < end <= marks[1][1]):
        raise ValueError("trace markers do not bracket both screenshots")
    if selections != [ui["event_ms"]]:
        raise ValueError("chapter ID or timestamp differs from logcat")
    counts = {sum(start * 1_000_000 <= ts + offset < end * 1_000_000 for ts in frames) for offset in offsets}
    if len(counts) != 1 or 0 in counts:
        raise ValueError("missing or ambiguous reader surface frame count")
    stats, = [p.trace_stats for p in trace.packet if p.HasField("trace_stats")]
    logcat = log_events(folder / "reader.log", trial["pid"], start, end)
    return {"chapter_event_ms": selections[0], "screenshot_end_ms": ui["warning_frame_end_ms"],
            "marker_ms": [ms - start for _, ms in marks], "reader_surface_frame_starts": counts.pop(),
            "main_process_log_tags": dict(logs), "code_mentions_ms": code_mentions,
            "logcat_uid_lines": logcat["uid_log_lines"],
            "logcat_code_mentions_ms": logcat["events_ms"].get("uid_110_or_illegal_access", []),
            "ftrace_bundles": sum(p.HasField("ftrace_events") for p in trace.packet),
            "chunks_discarded": stats.chunks_discarded, "invalid_packets": stats.invalid_packets}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(summarize(parser.parse_args().folder), indent=2))
