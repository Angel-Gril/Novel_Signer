"""Compare device time to a public HTTPS Date and Android's cached network time."""

import argparse
from email.parser import HeaderParser
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import re

from verify_reader_book_pair import verify


def compare(sample, first, last):
    begin, end = sample["http_interval"]
    if (sample["url"] != "https://fanqienovel.com/reader/7400646995532055065"
            or not first <= begin <= end or (last is not None and end > last)):
        raise ValueError("unexpected chapter link or HTTP measurement interval")
    status, *fields, tls = sample["http"]
    headers = HeaderParser().parsestr("\n".join(fields))
    dates = headers.get_all("Date", [])
    if (not re.fullmatch(r"HTTP/[\d.]+ 200(?: .*)?", status) or tls != "TLS_VERIFY=0"
            or len(dates) != 1 or int(headers.get("Age", "0")) != 0):
        raise ValueError("expected a verified HTTPS 200 with one Date and no positive Age")
    date = parsedate_to_datetime(dates[0])
    if date.utcoffset() is None:
        raise ValueError("HTTP date lacks a timezone")
    server_ms = int(date.timestamp()) * 1000
    clock = "\n".join(sample["time_detector"])
    if ("mEnvironment.isAutoTimeDetectionEnabled()=true" not in sample["time_detector"]
            or not {"INTERNET", "VALIDATED"} <= set(sample["capabilities"])):
        raise ValueError("missing automatic time or validated Internet capability")
    def reading(field):
        values = re.findall(r"^mEnvironment\." + field + r"\(\)=.*?\((\d+)\)$", clock, re.M)
        if len(values) != 1:
            raise ValueError("missing or ambiguous Android time field: " + field)
        return int(values[0])

    elapsed, wall = reading("elapsedRealtimeMillis"), reading("systemClockMillis")
    suggestions = re.findall(r"NetworkTimeSuggestion\{mUnixEpochTime=TimestampedValue\{"
                             r"mReferenceTimeMillis=(\d+), mValue=(\d+)\}", clock)
    if not suggestions:
        raise ValueError("missing Android network time suggestion")
    reference, value = max((int(r), int(v)) for r, v in suggestions)
    if reference > elapsed or not first <= wall <= begin:
        raise ValueError("network time snapshot out of order")
    # HTTP Date has one-second resolution; the server generated it somewhere
    # between the two device readings, assuming a contemporary response.
    return {"request_ms": end - begin, "device_minus_http_ms": [begin - server_ms - 1000, end - server_ms],
            "network_suggestion_age_ms": elapsed - reference,
            "device_minus_projected_network_ms": wall - (value + elapsed - reference)}


def verify_control(folder):
    trial, chapter = verify(folder, "凡人修仙，炼气长生（叩问仙缘）", "第2章 三娃子之死", "7400646995532055065")
    state = json.loads((folder / "directory_state.json").read_bytes())
    if (state["startup_pid"] != trial["pid"] or state["directory_pid"] != trial["pid"]
            or state["warning_count"] != 0 or state["cover_count"] != 1):
        raise ValueError("unexpected directory state before the tap")
    result = {"chapter": chapter}
    for name, first, last in (("before", trial["directory"]["interval_ms"][1], trial["action_ms"][0]),
                              ("after", trial["pages"][-1]["interval_ms"][1], None)):
        result[name] = compare(json.loads((folder / (name + ".json")).read_bytes()), first, last)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(verify_control(parser.parse_args().directory), ensure_ascii=False))
