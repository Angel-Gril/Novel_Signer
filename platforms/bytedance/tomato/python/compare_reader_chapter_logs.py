"""Summarize the two saved chapter-two logcat windows in the profile comparison."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re


LINE = re.compile(r"^\s*(\d+)\.(\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+([^:]+?):\s*(.*)$")
PARSER_COST = re.compile(r"parser cost:([\d.]+) ms")
CACHE_ERROR = re.compile(
    r"debug_tt:\s*(isEnableBigImgCache|isSplitMemCache|isEnablePrefetchImgCache|isUseOptHeifBitmap)"
    r":\s*t = java\.lang\.NullPointerException\b"
)


def load_capture(directory, stage):
    metadata = json.loads((directory / f"{stage}.json").read_bytes())
    screenshot = (directory / f"{stage}.png").read_bytes()
    if sha256(screenshot).hexdigest() != metadata["screen_sha256"]:
        raise ValueError(f"Screenshot digest mismatch for {stage}")
    return metadata


def summarize(directory, filename, start, pid=None):
    rows = []
    for line in (directory / filename).read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE.match(line)
        if m:
            stamp = int(m[1]) * 1000 + int(m[2])
            rows.append((stamp - start, m[3], m[4].strip(), m[5]))
    if pid is None:
        resumed = {p for t, p, tag, msg in rows if t < 0 and tag == "wm_on_resume_called"
                   and "com.dragon.read.reader.ui.ReaderActivity" in msg}
        if len(resumed) != 1:
            raise ValueError("Ambiguous reader PID before the chapter tap")
        pid = resumed.pop()
    process = [(t, tag, msg) for t, p, tag, msg in rows if p == pid]
    if not any(t < 0 for t, _, _ in process) or not any(t >= 2000 for t, _, _ in process):
        raise ValueError(f"Reader log does not bracket the two-second window in {filename}")

    cache_errors = Counter()
    parses = []
    count = 0
    for t, tag, msg in process:
        if 0 <= t < 2000:
            count += 1
            cache = CACHE_ERROR.search(msg)
            if cache and tag == "unknown":
                cache_errors[cache[1]] += 1
            cost = PARSER_COST.fullmatch(msg)
            if cost and tag == "textlayout":
                parses.append({"after_tap_ms": t, "parser_ms": float(cost[1])})
    return {"records": count, "textlayout": parses, "cache_option_exceptions": dict(cache_errors)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    work = load_capture(directory, "verified_chapter_two")
    owner = load_capture(directory, "owner_chapter_two")
    selected = json.loads((directory / "owner_chapter_two_selection.json").read_bytes())
    summaries = {
        "work_profile": summarize(directory, "post_verify.log", work["tap_device_ms"][0]),
        "owner": summarize(directory, "owner_control.log", selected["tap_ms"][0], owner["pid"]),
    }
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
