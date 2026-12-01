"""Verify the four cold-reader trials after two low-traffic directory windows."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from PIL import Image

from sample_android_uid_traffic import FIELDS

WARNING_BOX = (207, 1186, 873, 1238)
WARNING_PIXELS = "bb0f51cdb5eff743a81a4cafb5fe9152b0fc6775f1b9762b645b50caa1e2b281"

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


def screenshot_region(folder, sample, name, bounds):
    path = folder / (name + ".png")
    if hashlib.sha256(path.read_bytes()).hexdigest() != sample[name + "_sha256"]:
        raise ValueError("screenshot digest mismatch")
    with Image.open(path) as image:
        left, top, right, bottom = bounds
        if not (0 <= left < right <= image.width and 0 <= top < bottom <= image.height):
            raise ValueError("sample region outside screenshot")
        return hashlib.sha256(image.convert("RGB").crop(bounds).tobytes()).hexdigest()


def verify_trial(folder, action, back_control=False):
    base = json.loads((folder / "baseline.json").read_bytes())
    windows = base["windows"]
    failure = folder / "baseline_error.json"
    if base["threshold_bytes"] != 65536 or len(windows) > 18:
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
        if (gap != window["gap_bytes"] or streak != window["streak"] or window["tap"] is not None
                or window.get("back", False) is not False):
            raise ValueError("invalid idle baseline")
        if streak == 2 and i != len(windows) - 1:
            raise ValueError("baseline continued beyond its first qualifying pair")
        prev = window["after"]
    if failure.exists():
        err = json.loads(failure.read_bytes())
        if (not back_control or streak == 2 or len(windows) >= 18 or (folder / "sample.json").exists()
                or (folder / "window.png").exists() or err["stage"] != "idle_measure"
                or err["command"] != ["adb", "shell", "sh"] or type(err["returncode"]) is not int
                or err["returncode"] == 0):
            raise ValueError("invalid record of an interrupted baseline")
        return {"baseline_windows": len(windows), "qualified": False, "baseline_exit": err["returncode"]}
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
    tapped = action == "tap"
    expected_tap = [(left+right)//2, (top+bottom)//2] if tapped else None
    if (s["condition"] != action or s["after_directory"] != idle
            or t.get("back", False) is not (action == "back")
            or s["before_warning"] or not s["before_cover"] or gap != s["post_baseline_gap_bytes"]
            or gap_ms < 0 or gap_ms != s["post_baseline_gap_ms"] or t["tap"] != expected_tap
            or t["uid"] != windows[0]["uid"] or t["seconds"] != 6):
        raise ValueError("sample conditions disagree")
    start, end = t["action_ms"][0], t["after"]["poll_ms"][0]
    begin_frame, end_frame = s["window_frame_ms"]
    if not t["action_ms"][1] <= begin_frame <= end_frame < end:
        raise ValueError("frame was not captured inside the window")

    if back_control:
        if (s["after_activity"] != s["package"] + "/.reader.ui.ReaderActivity"
                or s["after_pid"] != s["pid"] or not s["pid"].isdigit()):
            raise ValueError("reader activity or process changed")
    box = target
    expected = screenshot_region(folder, s, "directory", target)
    if tapped:
        box = WARNING_BOX
        expected = WARNING_PIXELS
    elif action == "back":
        if (not s["after_cover_hint"] or s["after_title_bounds"] != [s["cover_title_bounds"]]
                or not s["cover_title"] or s["warning_after"]):
            raise ValueError("reader did not return to the cover")
        box = tuple(map(int, re.findall(r"\d+", s["cover_title_bounds"])))
        expected = screenshot_region(folder, s, "cover", box)
        if screenshot_region(folder, s, "directory", box) == expected:
            raise ValueError("cover title region does not distinguish the open directory")
    if screenshot_region(folder, s, "window", box) != expected:
        raise ValueError("unexpected pixels in the action window")

    chapter_times = []
    main_log_seen = False
    line_header = re.compile(r"^\s*(\d+)\.(\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+(\S+)\s*:")
    with (folder / "reader.log").open(encoding="utf-8", errors="replace") as log:
        for line in log:
            match = line_header.match(line)
            if match and match[3] == s["pid"]:
                stamp = int(match[1]) * 1000 + int(match[2])
                if not start <= stamp < end:
                    continue
                main_log_seen = True
                if match[4] == "ReRankManager" and re.search(
                        r"chapterIndex\s*=\s*1\b.*chapterId\s*=\s*7400646995532055065\b", line):
                    chapter_times.append(stamp - start)
    if (back_control and not main_log_seen) or len(chapter_times) != int(tapped):
        raise ValueError("unexpected chapter selection events")
    return {"baseline_windows": len(windows), "qualified": True, "pid": s["pid"],
            "baseline_gap_bytes": gap, "traffic": actual, "frame_end_ms": end_frame - start,
            "chapter_events_ms": chapter_times}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--control", choices=("idle", "back"), default="idle")
    args = parser.parse_args()
    results = {}
    for index, act in enumerate((args.control, "tap", "tap", args.control), 1):
        name = f"{index}_{act}"
        results[name] = verify_trial(args.directory / name, act, back_control=args.control == "back")
        if args.control == "back":
            previous = [results[name]]
            for attempt in (1, 2):
                retry = f"{name}_retry{attempt}"
                if not (args.directory / retry).is_dir():
                    continue
                if (len(previous) != attempt or previous[-1]["qualified"]
                        or (attempt == 2 and not any("baseline_exit" in r for r in previous))):
                    raise ValueError("unexpected repeat of control or selection trial")
                results[retry] = verify_trial(args.directory / retry, act, back_control=True)
                previous.append(results[retry])
    pids = [s["pid"] for s in results.values() if s["qualified"]]
    if len(set(pids)) != len(pids):
        raise ValueError("duplicate PID across cold launches")
    print(json.dumps(results, indent=2))
