"""Align chapter selection logs and captured reader frames to the device action clock."""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

from verify_reader_quiet_traffic import WARNING_BOX, WARNING_PIXELS, screenshot_region, verify_trial


LINE = re.compile(r"^\s*(\d+)\.(\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+([^:]+?)\s*:\s?(.*)$")
ADAPTER_PREFIX = "create Adapter for:readersaas.com.dragon.read.saas.rpc.model."
CHAPTER_ROW_PIXELS = "e1a991f8d9d2a1af070ac46d5a219205d7df5dee72618623ac367c8b7a0c6351"


def log_events(path, pid, start, end):
    events = defaultdict(list)
    uid_lines = main_lines = 0
    with path.open(encoding="utf-8", errors="replace") as log:
        for line in log:
            row = LINE.match(line)
            if not row:
                continue
            stamp = int(row[1] + row[2])
            if not start <= stamp < end:
                continue
            ms = stamp - start
            uid_lines += 1
            if re.search(r"(?<!\w)110(?!\w)", row[5]) or "ILLEGAL_ACCESS" in row[5]:
                events["uid_110_or_illegal_access"].append(ms)
            if row[3] != pid:
                continue
            main_lines += 1
            tag, message = row[4], row[5]
            if tag == "BaseAdapterFactory" and message.startswith(ADAPTER_PREFIX):
                model = message.removeprefix(ADAPTER_PREFIX)
                if model in ("FullResponse", "BatchFullResponse"):
                    events[model].append(ms)
            elif tag == "ReRankManager" and re.search(
                    r"chapterIndex\s*=\s*1\b.*chapterId\s*=\s*7400646995532055065\b", message):
                events["chapter_2"].append(ms)
            elif tag == "System.out" and message == "KmpNetworkManager, reportOK":
                events["reportOK"].append(ms)
            elif tag.startswith("[MNetDownloader|") and "ERR_TTNET_APP_TIMED_OUT" in message:
                events["downloader_timeout"].append(ms)
    return {"uid_log_lines": uid_lines, "main_log_lines": main_lines, "events_ms": dict(events)}


def timeline(folder):
    sequence = (folder / "sequence.json").exists()
    if sequence:
        s = json.loads((folder / "sequence.json").read_bytes())
        start, previous = s["action_ms"]
        end = s["end_ms"]
        bounds = list(map(int, re.findall(r"\d+", s["target_bounds"])))
        left, top, right, bottom = bounds
        if (s["after_pid"] != s["pid"] or s["after_activity"] != "com.dragon.read/.reader.ui.ReaderActivity"
                or s["warning_bounds"] != ["[207,1186][873,1238]"] or not start <= previous < end
                or s["tap"] != [(left + right) // 2, (top + bottom) // 2]):
            raise ValueError("reader, action, or warning node differs")
        if screenshot_region(folder, s, "directory", WARNING_BOX) == WARNING_PIXELS:
            raise ValueError("warning already present in the directory")
        if screenshot_region(folder, s, "directory", bounds) != CHAPTER_ROW_PIXELS:
            raise ValueError("selected row differs from the verified second chapter")
        if len(s["frames"]) != 5:
            raise ValueError("expected five sequential screenshots")
        frames = []
        for index, frame in enumerate(s["frames"]):
            begin, finish = frame["interval"]
            if not previous <= begin <= finish < end:
                raise ValueError("invalid frame interval")
            name = f"frame{index}"
            pixels = screenshot_region(folder, {name + "_sha256": frame["sha256"]}, name, WARNING_BOX)
            frames.append([begin - start, finish - start, pixels == WARNING_PIXELS])
            previous = finish
        if not frames or not any(frame[2] for frame in frames):
            raise ValueError("no frame matches the verified warning")
        condition = "tap"
    else:
        s = json.loads((folder / "sample.json").read_bytes())
        condition = s["condition"]
        verify_trial(folder, condition, back_control=condition == "back")
        start = s["traffic"]["action_ms"][0]
        end = s["traffic"]["after"]["poll_ms"][0]
        begin, finish = s["window_frame_ms"]
        warning = screenshot_region(folder, s, "window", WARNING_BOX) == WARNING_PIXELS
        frames = [[begin - start, finish - start, warning]]
    result = log_events(folder / "reader.log", s["pid"], start, end)
    if sequence and not result["main_log_lines"]:
        raise ValueError("empty main-process observation window")
    if not sequence and len(result["events_ms"].get("chapter_2", [])) != int(condition == "tap"):
        raise ValueError("chapter selection log differs from action")
    return {"window_ms": end - start, "frames_begin_end_warning": frames, **result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    for path in parser.parse_args().folders:
        print(json.dumps({"folder": path.name, **timeline(path)}))
