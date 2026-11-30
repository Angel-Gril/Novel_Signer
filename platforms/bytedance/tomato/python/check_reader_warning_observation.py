"""Verify the held-cover and post-swipe observations from a reader capture."""
import argparse
import json
from pathlib import Path
import re


ACTIVITY = "com.dragon.read/.reader.ui.ReaderActivity"
APK_SHA256 = "2aebb1e98f96f8f4f66e136c435a6b93b6576d849f836d3d6e2028e44cacb36b"


def sizes_by_view(views):
    sizes = {entry["view"]: entry["size"] for entry in views}
    if len(sizes) != len(views) or any(entry["class"] != "com.dragon.read.base.basescale.ScaleTextView" for entry in views):
        raise ValueError("unexpected or duplicate warning view")
    return sizes


def check_record(row):
    if row.get("failure") or row["apk_sha256"] != APK_SHA256:
        raise ValueError("incomplete capture or unexpected build")
    if row["pid"] != row["final_pid"] or row["pid"] != row["end_pid"] or row["end_activity"] != ACTIVITY:
        raise ValueError("reader process or foreground activity changed")
    if any(row[key]["state"] != "book_cover" for key in ("reader_before", "reader_before_swipe")):
        raise ValueError("expected the cover on both observations before the swipe")
    after = row["reader_after"]
    if (after["state"] != "version_warning" or after["label"] != "当前版本不安全，请到正规应用市场下载"
            or row["reader_recheck"] != after):
        raise ValueError("expected the same visible warning after the swipe and on recheck")
    bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", after["bounds"])
    if not bounds:
        raise ValueError("invalid accessibility bounds")
    left, top, right, bottom = map(int, bounds.groups())
    before = sizes_by_view(row["views_before_swipe"])
    later = sizes_by_view(row["views_after_swipe"])
    if len(before) != 2 or any(size != [0, 0] or later.get(view) != size for view, size in before.items()):
        raise ValueError("expected both zero-sized views to persist")
    added = [size for view, size in later.items() if view not in before]
    if right <= left or bottom <= top or added != [[right - left, bottom - top]]:
        raise ValueError("expected one new view matching the visible text bounds")
    windows = row["log_windows"]
    cover, hold, swipe, recheck = (windows[key] for key in ("cover", "hold", "swipe", "recheck"))
    if not (cover["begin_ms"] <= hold["begin_ms"] <= hold["end_ms"] - 10000
            and hold["end_ms"] == cover["end_ms"] == swipe["begin_ms"] < swipe["end_ms"]
            and swipe["end_ms"] == recheck["begin_ms"] < recheck["end_ms"]):
        raise ValueError("inconsistent device time windows")
    for window in (cover, hold, swipe, recheck):
        if any(not window["begin_ms"] <= match["first_ms"] < window["end_ms"] for match in window["matches"]):
            raise ValueError("log match outside its time window")
    return {"hold_ms": hold["end_ms"] - hold["begin_ms"], "warning_view_size": added[0],
            "swipe_error_lines": swipe["levels"].get("E", 0),
            "swipe_log_matches": [m["reason"] for m in swipe["matches"]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, nargs="+")
    for path in parser.parse_args().capture:
        print(json.dumps(check_record(json.loads(path.read_bytes()))))


if __name__ == "__main__":
    main()
