"""Verify the four cold-reader trials after two low-traffic directory windows."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from PIL import Image

from sample_android_uid_traffic import FIELDS


def delta(before, after):
    totals = [0] * len(FIELDS)
    if not before["buckets"].keys() <= after["buckets"].keys():
        raise ValueError("traffic history lost a bucket")
    for key, counters in after["buckets"].items():
        old = before["buckets"].get(key, [0] * len(FIELDS))
        if len(counters) != len(FIELDS) or len(old) != len(FIELDS):
            raise ValueError("expected four UID counters per bucket")
        for i, (a, b) in enumerate(zip(old, counters, strict=True)):
            if b < a:
                raise ValueError("traffic counter decreased")
            totals[i] += b - a
    return dict(zip(FIELDS, totals, strict=True))


def byte_count(change):
    return change["rx_bytes"] + change["tx_bytes"]


def verify_window(sample):
    before, after = sample["before"], sample["after"]
    times = before["poll_ms"] + sample["action_ms"] + after["poll_ms"]
    if len(times) != 6 or times != sorted(times) or after["poll_ms"][0] - sample["action_ms"][1] < 6000:
        raise ValueError("invalid six-second measurement window")
    result = delta(before, after)
    if result != sample["delta"]:
        raise ValueError("saved traffic delta differs from bucket counts")
    return result


def verify_trial(folder, action):
    base = json.loads((folder / "baseline.json").read_bytes())
    windows = base["windows"]
    if base["threshold_bytes"] != 65536 or not 2 <= len(windows) <= 18:
        raise ValueError("unexpected threshold or baseline length")
    streak = 0
    prev = None
    for i, window in enumerate(windows):
        if prev is not None and window["before"]["poll_ms"][0] < prev["poll_ms"][1]:
            raise ValueError("overlapping baseline windows")
        if window["uid"] != windows[0]["uid"] or window["seconds"] != 6:
            raise ValueError("UID or sample duration changed")
        gap = 0 if prev is None else byte_count(delta(prev, window["before"]))
        this_window = byte_count(verify_window(window))
        streak = streak + 1 if this_window + gap <= 65536 else 0
        if gap != window["gap_bytes"] or streak != window["streak"] or window["tap"] is not None:
            raise ValueError("invalid idle baseline")
        if streak == 2 and i != len(windows) - 1:
            raise ValueError("baseline continued beyond its first qualifying pair")
        prev = window["after"]
    if streak != 2:
        if len(windows) != 18 or (folder / "sample.json").exists():
            raise ValueError("invalid measurement after unqualified baseline")
        return {"baseline_windows": len(windows), "qualified": False}

    s = json.loads((folder / "sample.json").read_bytes())
    t = s["traffic"]
    actual = verify_window(t)
    gap = byte_count(delta(prev, t["before"]))
    gap_ms = t["before"]["poll_ms"][0] - prev["poll_ms"][1]
    target = tuple(map(int, re.findall(r"\d+", s["target_bounds"])))
    left, top, right, bottom = target
    idle = action == "idle"
    expected_tap = None if idle else [(left+right)//2, (top+bottom)//2]
    if (s["condition"] != action or s["after_directory"] != idle or (t["tap"] is None) != idle
            or s["before_warning"] or not s["before_cover"] or gap != s["post_baseline_gap_bytes"]
            or gap_ms < 0 or gap_ms != s["post_baseline_gap_ms"] or t["tap"] != expected_tap
            or t["uid"] != windows[0]["uid"] or t["seconds"] != 6):
        raise ValueError("sample conditions disagree")
    start, end = t["action_ms"][0], t["after"]["poll_ms"][0]
    begin_frame, end_frame = s["window_frame_ms"]
    if not t["action_ms"][1] <= begin_frame <= end_frame < end:
        raise ValueError("frame was not captured inside the window")

    box = target if idle else (207, 1186, 873, 1238)
    regions = {}
    for name in ("directory", "window"):
        path = folder / (name + ".png")
        if hashlib.sha256(path.read_bytes()).hexdigest() != s[name + "_sha256"]:
            raise ValueError("screenshot digest mismatch")
        with Image.open(path) as image:
            regions[name] = hashlib.sha256(image.convert("RGB").crop(box).tobytes()).hexdigest()
    expected = regions["directory"] if idle else "bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281"
    if regions["window"] != expected:
        raise ValueError("unexpected chapter row or warning pixels in the frame")

    chapter_times = []
    with (folder / "reader.log").open(encoding="utf-8", errors="replace") as log:
        for line in log:
            match = re.match(r"^\s*(\d+)\.(\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+ReRankManager\s*:", line)
            if match and match[3] == s["pid"] and re.search(
                    r"chapterIndex\s*=\s*1\b.*chapterId\s*=\s*7400646995532055065\b", line):
                stamp = int(match[1]) * 1000 + int(match[2])
                if start <= stamp < end:
                    chapter_times.append(stamp - start)
    if len(chapter_times) != (0 if idle else 1):
        raise ValueError("unexpected chapter selection events")
    return {"baseline_windows": len(windows), "qualified": True, "pid": s["pid"],
            "baseline_gap_bytes": gap, "traffic": actual, "frame_end_ms": end_frame - start,
            "chapter_events_ms": chapter_times}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    results = {}
    for index, act in enumerate(("idle", "tap", "tap", "idle"), 1):
        name = f"{index}_{act}"
        results[name] = verify_trial(args.directory / name, act)
    pids = [s["pid"] for s in results.values() if s["qualified"]]
    if len(set(pids)) != len(pids):
        raise ValueError("duplicate PID across cold launches")
    print(json.dumps(results, indent=2))
