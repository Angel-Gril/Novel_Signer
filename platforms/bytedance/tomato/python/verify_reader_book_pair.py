"""Verify the two cold launches, selected chapters, and warning screenshots."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from reader_chapter_timeline import LINE
from verify_reader_quiet_traffic import WARNING_BOX, WARNING_PIXELS, screenshot_region


def verify(folder, title, chapter, chapter_id):
    s = json.loads((folder / "trial.json").read_bytes())
    start, end = s["action_ms"]
    if (s["cover_title"] != title or s["directory_title"] != title or s["chapter"] != chapter
            or "LaunchState: COLD" not in s["launch"] or "Status: ok" not in s["launch"]):
        raise ValueError("unexpected launch, title, or chapter")
    left, top, right, bottom = map(int, re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", s["bounds"]).groups())
    if not left < right or not top < bottom or s["coords"] != [(left+right)//2, (top+bottom)//2]:
        raise ValueError("tap outside the center of the chapter row")
    if len(s["pages"]) != 2:
        raise ValueError("expected two post-selection screenshots")
    marks = []
    images = [("cover", s["cover"]), ("directory", s["directory"])]
    images.extend((f"page{i}", frame) for i, frame in enumerate(s["pages"]))
    for name, frame in images:
        after = name.startswith("page")
        if name == "page0":
            marks.extend((start, end))
        begin_frame, end_frame = frame["interval_ms"]
        marks.extend((begin_frame, end_frame))
        pixels = screenshot_region(folder, {name + "_sha256": frame["sha256"]}, name, WARNING_BOX)
        if (pixels == WARNING_PIXELS) != after:
            raise ValueError("unexpected warning pixels in " + name)
        if after and (frame["warning_bounds"] != ["[207,1186][873,1238]"] or frame["same_chapter_row"]):
            raise ValueError("unexpected reader nodes")
    if marks != sorted(marks):
        raise ValueError("unordered screenshots or action")
    selection = []
    pattern = re.compile(r"chapterIndex\s*=\s*1\b.*chapterId\s*=\s*" + chapter_id + r"\b")
    with (folder / "reader.log").open(encoding="utf-8", errors="replace") as log:
        for line in log:
            m = LINE.match(line)
            if m and m[3] == s["pid"] and m[4] == "ReRankManager" and pattern.search(m[5]):
                elapsed = int(m[1] + m[2]) - start
                if 0 <= elapsed < 2000:
                    selection.append(elapsed)
    if len(selection) != 1:
        raise ValueError("expected one selection event for this chapter")
    return s, {"chapter": chapter, "event_ms": selection[0],
               "warning_frame_end_ms": [frame["interval_ms"][1] - start for frame in s["pages"]]}


def verify_browser(folder, chapter_id, chapter, native):
    web = json.loads((folder / "browser.json").read_bytes())
    expected_url = "https://fanqienovel.com/reader/" + chapter_id
    if (web["requested_url"] != expected_url or "Status: ok" not in web["launch"]
            or not web["activity"].startswith("mark.via/")):
        raise ValueError("browser launch or chapter link differs")
    titles = [n["text"] for n in web["nodes"] if n["package"] == "mark.via"
              and n["class"] == "android.widget.TextView" and chapter in n["text"]
              and n["text"].endswith("在线免费阅读_番茄小说官网")]
    if len(titles) != 1:
        raise ValueError("expected the chapter title in the browser")
    frame = web["page"]
    start, end = frame["interval_ms"]
    if not start <= end < native["cover"]["interval_ms"][0]:
        raise ValueError("browser screenshot must precede the client observation")
    if hashlib.sha256((folder / "browser.png").read_bytes()).hexdigest() != frame["sha256"]:
        raise ValueError("browser screenshot digest differs")
    return titles[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--with-browser", action="store_true", help="also verify the preceding Via capture")
    args = parser.parse_args()
    folder = args.directory
    other, result = verify(folder / "other", "锦衣夜行九万里", "第2章 公子醒了", "7413612654951924249")
    original, control = verify(folder / "original", "凡人修仙，炼气长生（叩问仙缘）", "第2章 三娃子之死", "7400646995532055065")
    if (other["pid"] == original["pid"] or other["apk_sha256"] != original["apk_sha256"]
            or other["pages"][-1]["interval_ms"][1] >= original["cover"]["interval_ms"][0]):
        raise ValueError("expected successive, independent launches of the same APK")
    if args.with_browser:
        result["browser_title"] = verify_browser(folder / "other", "7413612654951924249", result["chapter"], other)
        control["browser_title"] = verify_browser(folder / "original", "7400646995532055065", control["chapter"], original)
    print(json.dumps([result, control], ensure_ascii=False))
