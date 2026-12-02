"""Measure local event receipt times relative to main-thread message 4 dispatch."""

import argparse
import json
from pathlib import Path


def verify(path):
    lines = path.read_text(encoding="utf8").strip().splitlines()
    prefix = "INSTRUMENTATION_RESULT: result="
    if len(lines) != 2 or not lines[0].startswith(prefix) or lines[1] != "INSTRUMENTATION_CODE: -1":
        raise ValueError("incomplete instrumentation receipt")
    data = json.loads(lines[0][len(prefix):])
    call = data["completion"]
    if (data["context"] != "local.reader.certprobe" or data["reject_signature_mismatch"] is not True
            or not (data["same_directory"] and call["source_absent_after"] and call["target_absent_after"])
            or (data["source"], data["target"]) != ("update.apk.part", "update.apk")):
        raise ValueError("unexpected fixture or final paths")
    events = call["events"]
    if [e["event"] for e in events] != ["app_update", "test_package_download_state", "test_invitation_download"]:
        raise ValueError("incomplete or reordered events")
    first, second, last = [e["data"] for e in events]
    if ("download" != events[0]["label"] or first["success"] != 0
            or second["package_download_state"] != 0 or last["status"] != "fail"
            or not (first["errorMsg"] == second["fail_reason_download"] == last["error_msg"])):
        raise ValueError("inconsistent failure fields")
    if "candidate_version" in call:
        if (call["query_package"] != "com.dragon.read" or call["candidate_version"] != "7.4.7.32"
                or call["bytes_before"] != 153523611 or first["errorMsg"] != "sign check error"
                or first["wrong_apk"] is not True or first["apk_package"] != "com.dragon.read"):
            raise ValueError("unexpected signature case")
        case = "signature"
    else:
        if first["errorMsg"] != "/storage/emulated/0/Android/data/local.reader.certprobe/files/update/update.apk.part is not a file.":
            raise ValueError("unexpected missing-source case")
        case = "missing_source"
    dispatch = call["dispatch"]
    workers = {e["tid"] for e in events}
    if (dispatch["message"] != 4 or dispatch["dispatch_tid"] != data["pid"] or len(workers) != 1
            or len(workers | {data["pid"], dispatch["caller_tid"]}) != 3
            or not all(e["completion_task"] is True for e in events)):
        raise ValueError("unexpected message, thread or callback")
    start = dispatch["dispatch_begin_ns"]
    times = [e["received_ns"] for e in events]
    if min(start, *times) <= 0 or times != sorted(times):
        raise ValueError("invalid monotonic timestamps")
    return {"case": case, "event_minus_dispatch_ns": [t - start for t in times]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", nargs="+", type=Path)
    for receipt in parser.parse_args().receipts:
        print(json.dumps(verify(receipt)))
