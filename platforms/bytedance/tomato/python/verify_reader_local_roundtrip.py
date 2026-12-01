"""Check two online chapter selections bracketing local page turns in one reader process."""

import argparse
import json
import re
from pathlib import Path

from reader_chapter_timeline import CHAPTER_ROW_PIXELS, log_events
from verify_reader_quiet_traffic import WARNING_BOX, WARNING_PIXELS, screenshot_region


COMPONENT = "com.dragon.read/.reader.ui.ReaderActivity"
TEXT = "531493eeb21dbbd3673a184ea62b40515029ecdbc8e48c230d73d28cc1973366"
BODY = (0, 160, 1080, 2120)
FIRST = "95ec2b165e5000c702052a181e5c217c7bfb5eac70362cdeb213f7f7d8dcb2d1"
SECOND = "bb0e3ebe92ea49ef636e519bbe09fcb3712c206555e192d2ed019b1543cfd19c"


def verify(folder):
    session = json.loads((folder / "session.json").read_bytes())
    if session["text_sha256"] != TEXT:
        raise ValueError("unexpected local text fixture")
    stages = ("first_cover", "first", "local_page1", "local_page2", "local_back", "last_cover", "last")
    instances, chapter_events = [], {}
    previous = 0
    for stage in stages:
        data = json.loads((folder / (stage + ".json")).read_bytes())
        pid, instance = data["pid"], data["activity_instance"]
        if (session["pid"] != pid or instance != data["resumed_after"] or
                sum(header.split()[:3] == [COMPONENT, instance, "pid=" + pid] for header in data["activity_headers"]) != 1
                or not previous < data["start_ms"] <= data["end_ms"]):
            raise ValueError("wrong process, foreground instance, or capture interval")
        instances.append(instance)
        warning = stage in ("first", "last")
        image = {stage + "_sha256": data["screen_sha256"]}
        region = screenshot_region(folder, image, stage, WARNING_BOX)
        if (region == WARNING_PIXELS) != warning:
            raise ValueError("unexpected warning region")
        if warning:
            selection = json.loads((folder / (stage + "_selection.json")).read_bytes())
            if (selection["text"] != "第2章 三娃子之死" or selection["warning_nodes"] or
                    not selection["cover_nodes"] or not previous < selection["tap_ms"][0] <= selection["tap_ms"][1] < data["start_ms"]):
                raise ValueError("unexpected chapter selection")
            name = stage + "_directory"
            bounds = tuple(map(int, re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", selection["bounds"]).groups()))
            if screenshot_region(folder, {name + "_sha256": selection["directory_sha256"]}, name, bounds) != CHAPTER_ROW_PIXELS:
                raise ValueError("selected row differs from the verified chapter")
            t = selection["tap_ms"][0]
            events = log_events(folder / (stage + "_reader.log"), pid, t, t + 2000)
            if not events["main_log_lines"]:
                raise ValueError("empty selection log")
            chapter_events[stage] = events["events_ms"].get("chapter_2", [])
        elif stage.startswith("local"):
            expected = SECOND if stage == "local_page2" else FIRST
            if screenshot_region(folder, image, stage, BODY) != expected:
                raise ValueError("local page differs from the numbered text reference")
        elif not any(n["text"] == "左滑开始阅读" for n in data["nodes"]):
            raise ValueError("missing cover before selection")
        previous = data["end_ms"]
    a, b, c = instances[0], instances[2], instances[-1]
    if len({a, b, c}) != 3 or instances != [a, a, b, b, b, c, c]:
        raise ValueError("expected three distinct reader instances in sequence")
    return chapter_events


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify(parser.parse_args().directory)))
