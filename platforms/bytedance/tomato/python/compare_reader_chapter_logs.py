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


def response_adapter(tag, message):
    prefix = "create Adapter for:readersaas.com.dragon.read.saas.rpc.model."
    if tag == "BaseAdapterFactory" and message.startswith(prefix):
        model = message[len(prefix):]
        if model in ("FullResponse", "BatchFullResponse"):
            return model
    return None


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
    adapters = {"FullResponse": [], "BatchFullResponse": []}
    count = 0
    for t, tag, msg in process:
        if 0 <= t < 2000:
            count += 1
            adapter = response_adapter(tag, msg)
            if adapter:
                adapters[adapter].append(t)
            cache = CACHE_ERROR.search(msg)
            if cache and tag == "unknown":
                cache_errors[cache[1]] += 1
            cost = PARSER_COST.fullmatch(msg)
            if cost and tag == "textlayout":
                parses.append({"after_tap_ms": t, "parser_ms": float(cost[1])})
    return {"records": count, "textlayout": parses, "cache_option_exceptions": dict(cache_errors),
            "adapter_ms": adapters}


def repeat_pair(directory):
    from verify_reader_quiet_traffic import WARNING_BOX, WARNING_PIXELS, screenshot_region

    cold = json.loads((directory / "cold.json").read_bytes())
    if "LaunchState: COLD" not in cold["launch"] or "Status: ok" not in cold["launch"]:
        raise ValueError("missing cold launch")
    results = {}
    previous = None
    first_warning = None
    for stage in ("first", "repeat"):
        s = load_capture(directory, stage)
        selection = json.loads((directory / f"{stage}_selection.json").read_bytes())
        begin, end = selection["tap_ms"]
        if (s["pid"] != cold["pid"] or not begin <= end <= s["start_ms"] <= s["end_ms"]
                or selection["text"] != "第2章 三娃子之死"
                or selection["warning_nodes"] != int(stage == "repeat")
                or selection["cover_nodes"] != int(stage == "first")):
            raise ValueError("unexpected chapter, timing, or initial page")
        if previous and (s["activity_instance"] != previous["activity_instance"] or begin <= previous["end_ms"]):
            raise ValueError("comparison must occur in order in one reader activity")
        directory_image = (directory / f"{stage}_directory.png").read_bytes()
        if sha256(directory_image).hexdigest() != selection["directory_sha256"]:
            raise ValueError("directory capture digest differs")
        if screenshot_region(directory, {stage + "_sha256": s["screen_sha256"]}, stage, WARNING_BOX) != WARNING_PIXELS:
            raise ValueError("warning pixels differ")
        warning, = [v for v in s["laid_out"] if v["resource"] == "d8u" and tuple(v["bounds"]) == WARNING_BOX]
        if stage == "first":
            first_warning = warning["object"]
        elif warning["object"] != first_warning:
            raise ValueError("warning view identifier changed")
        results[stage] = summarize(directory, "reader.log", begin, s["pid"])
        previous = s
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--repeat-pair", type=Path, help="also verify a cold tap and reselection in one process")
    args = parser.parse_args()
    directory = args.directory
    work = load_capture(directory, "verified_chapter_two")
    owner = load_capture(directory, "owner_chapter_two")
    selected = json.loads((directory / "owner_chapter_two_selection.json").read_bytes())
    summaries = {
        "work_profile": summarize(directory, "post_verify.log", work["tap_device_ms"][0]),
        "owner": summarize(directory, "owner_control.log", selected["tap_ms"][0], owner["pid"]),
    }
    if args.repeat_pair:
        summaries["repeat_pair"] = repeat_pair(args.repeat_pair)
    print(json.dumps(summaries, indent=2))


if __name__ == "__main__":
    main()
