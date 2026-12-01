"""Check which archived observations identify both the reader outcome and the chapter."""

import argparse
import hashlib
import json
from pathlib import Path
import re
from xml.etree import ElementTree

from reader_chapter_timeline import log_events
from verify_reader_book_pair import verify
from verify_reader_quiet_traffic import WARNING_PIXELS, screenshot_region


CHAPTER_ID = "7400646995532055065"
TITLE = "三娃子之死"


def checked_bytes(path, digest):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"capture hash mismatch: {path.name}")
    return data


def rows(path, digest):
    return [json.loads(line) for line in checked_bytes(path, digest).splitlines()]


def one(capture, event):
    matches = [r for r in capture if r.get("event") == event]
    if len(matches) != 1:
        raise ValueError(f"expected one {event} event")
    return matches[0]


def audit(workspace):
    private = workspace / "_private_runtime"
    nov17 = private / "cloud_tomato_27043_20261117"
    oct_rows = rows(workspace / "_vm9_gadget_reader_20261031_v5.jsonl",
                    "05df5e04bbb0bf0c1bcd179d4e4d93c2ec1a3994e0d4b8193c9a5f0341773aaf")
    nov_rows = rows(nov17 / "cronet-reader-json-n.jsonl",
                    "e5cf1e0b77b17f99ab595d6cab8d522d4faa19a00000adae6c4e8f83246fac0c")
    fill_rows = rows(private / "cronet_stream_fill_20261118" / "cronet-fill-q.jsonl",
                     "9d0fd8f69429e81cecc64369bced439872895672daa54a86ef3bba7dec2fe14e")
    for capture in (oct_rows, nov_rows, fill_rows):
        for record in capture:
            text = json.dumps(record, ensure_ascii=False)
            if CHAPTER_ID in text or TITLE in text:
                raise ValueError("target chapter named in historical capture; review attribution")

    store = one(oct_rows, "response_deserialized")
    if (store["http_status"], store["business_code"], store["response_class"]) != (
            200, 110, "com.dragon.read.pbrpc.BookstoreTabResponse"):
        raise ValueError("unexpected October response")
    if not any(r.get("event") == "error_code_exception_created" and r.get("code") == 110
               and r.get("error_kind") == "ILLEGAL_ACCESS" for r in oct_rows):
        raise ValueError("missing October exception classification")

    decode = [one(nov_rows, "route_reader_json_" + phase) for phase in ("input", "decoded", "consumer")]
    sequence = [r["sequence"] for r in decode]
    if (sequence != list(range(sequence[0], sequence[0] + 3)) or not decode[1]["tracked"]
            or len({(r["thread_id"], r["decode_id"]) for r in decode}) != 1
            or any(r["code"] != 110 for r in decode)):
        raise ValueError("reader JSON events disagree")
    xml = checked_bytes(nov17 / "json-n-final.xml", "26ef72e97bea052ebd75e53ca6d30fb6a30f2ba5d086e669cb47dafc940bde08")
    root = ElementTree.fromstring(xml)
    warning, = [n for n in root.iter("node") if n.get("resource-id") == "com.dragon.read:id/d8u"
                and n.get("text") == "当前版本不安全，请到正规应用市场下载"]
    if any(TITLE in value or CHAPTER_ID in value for n in root.iter() for value in n.attrib.values()):
        raise ValueError("final UI identifies the chapter")
    bounds = tuple(map(int, re.findall(r"\d+", warning.attrib["bounds"])))
    digest = {"json-n-final_sha256": "f4aca96dcf0ca8b446cd571ec254fdc3659f92994e6a1c0d6327b6733c26764c"}
    if screenshot_region(nov17, digest, "json-n-final", bounds) != WARNING_PIXELS:
        raise ValueError("historical warning pixels differ")

    status = [r for r in fill_rows if r.get("event") == "route_fill_adapter_complete" and r.get("http_status") == 200]
    consumer = one(fill_rows, "route_stream_reader_consumer")
    if consumer["code"] != 110 or not any(r["decode_id"] == consumer["decode_id"]
                                          and r["sequence"] < consumer["sequence"] for r in status):
        raise ValueError("November 18 HTTP and reader observations disagree")

    current = private / "reader_clock_control_20261201_163648"
    checked_bytes(current / "reader.log", "fb3789fcbd3fd4b4fae14ac10c7ec27e0f67fe4726c6cb2374fd225f141d3f20")
    trial, chapter = verify(current, "凡人修仙，炼气长生（叩问仙缘）", "第2章 " + TITLE, CHAPTER_ID)
    start = trial["action_ms"][0]
    end = trial["pages"][-1]["interval_ms"][1]
    events = log_events(current / "reader.log", trial["pid"], start, end)
    return {"october_response_class": store["response_class"], "november_17_code_events": sequence,
            "november_17_warning_bounds": bounds, "november_18_read_code": consumer["code"],
            "historical_captures_with_literal_target": 0, "december_target_event_ms": chapter["event_ms"],
            "december_window_ms": end - start, "december_uid_log_lines": events["uid_log_lines"],
            "december_110_or_illegal_access_ms": events["events_ms"].get("uid_110_or_illegal_access", [])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace", type=Path)
    print(json.dumps(audit(parser.parse_args().workspace), indent=2))
