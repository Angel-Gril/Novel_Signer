"""Check a direct callback observation for internal consistency, without replay."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from check_recorded_callback_boundary import parse_report, read_report


IDENTITY = ("callsite_offset", "cursor_offset", "wrapper_offset", "target_offset")
ENTRY_FLAGS = ("VM_callback_executed", "wrapper_entered", "target_entered")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, name, minimum=0):
    require(type(value) is int and value >= minimum, f"invalid {name}")
    return value


def boundary(value):
    require(isinstance(value, dict), "missing callback boundary")
    for field in IDENTITY:
        text = value.get(field)
        require(isinstance(text, str) and re.fullmatch(r"0x[0-9a-f]+", text),
                f"invalid boundary {field}")
    for field in ENTRY_FLAGS:
        require(value.get(field) is False, f"boundary already entered or missing {field}")
    for field in ("target_and_wrapper_in_executable_library_segments",
                  "wrapper_code_matches_original_library", "target_code_matches_original_library"):
        require(value.get(field) is True, f"missing boundary {field}")
    return value


def check_dispatch(value, following):
    require(isinstance(value, dict), "missing dispatch observation")
    trace = value["instruction_trace"]
    require(isinstance(trace, list) and len(trace) > 0 and all(type(x) is str for x in trace),
            "missing dispatch instruction trace")
    require(integer(value["instruction_count"], "dispatch instruction count", 1) == len(trace),
            "dispatch instruction count differs from recorded trace")
    observed = set(trace)
    for role in ("callsite", "wrapper", "target"):
        require("main:" + following[f"{role}_offset"] not in observed,
                f"dispatch executed next callback {role}")
    writes = value["write_observations"]
    require(isinstance(writes, list), "missing dispatch write observations")
    for row in writes:
        require(row["PC"] in observed, "dispatch write PC absent from dispatch trace")
        require(row["phase"] == "dispatch", "write belongs to a different phase")
        integer(row["address"], "dispatch write address")
        integer(row["width"], "dispatch write width", 1)


def check(report, ordinal, parent=None, *, parent_sha256=None):
    try:
        integer(ordinal, "requested ordinal", 1)
        require(integer(report["callback"], "callback", 1) == ordinal, "callback ordinal differs")
        entry = boundary(report["entry"]["boundary"])
        following = boundary(report["next_boundary"])
        require(int(following["cursor_offset"], 16) > int(entry["cursor_offset"], 16),
                "next cursor did not advance")
        ret = report["return"]
        for field in ("returned", "sp_restored", "x19_x29_restored"):
            require(ret.get(field) is True, f"unconfirmed {field}")
        require(ret["return_pc"] == hex(int(entry["callsite_offset"], 16) + 4),
                "return PC differs from VM resume")
        trace = ret["instruction_trace"]
        require(isinstance(trace, list) and len(trace) >= 3 and all(type(x) is str for x in trace),
                "missing instruction trace")
        require(ret.get("instruction_observation_scope") == "wrapper_entry_through_VM_resume",
                "instruction coverage must explicitly exclude subsequent dispatch")
        require(integer(ret["instruction_observation_count"], "instruction count") == len(trace),
                "instruction count differs from recorded trace")
        for role in ("wrapper", "target"):
            require(integer(ret[f"{role}_entries"], f"{role} entries") == 1,
                    f"expected one {role} entry")
            require(trace.count("main:" + entry[f"{role}_offset"]) == 1,
                    f"trace disagrees with {role} entry count")
        require(trace[0] == "main:" + entry["wrapper_offset"] and
                trace[-1] == "main:" + ret["return_pc"], "trace endpoints differ")
        require(trace.index("main:" + entry["wrapper_offset"]) <
                trace.index("main:" + entry["target_offset"]), "target precedes wrapper")
        writes = ret["write_observations"]
        require(isinstance(writes, list), "missing write observations")
        require(integer(ret["native_write_count"], "native write count") == len(writes),
                "write count differs from observations")
        observed = set(trace)
        for row in writes:
            require(row["PC"] in observed, "write PC absent from callback trace")
            if "phase" in row:
                require(row["phase"] == "callback", "callback write belongs to a different phase")
            integer(row["address"], "write address")
            integer(row["width"], "write width", 1)
        if "dispatch_after_return" in report:
            check_dispatch(report["dispatch_after_return"], following)
        events = ret["new_allocator_events"]
        require(isinstance(events, list), "missing allocator event list")
        live_delta = 0
        for event in events:
            require(isinstance(event, list) and len(event) >= 2, "invalid allocator event")
            require(event[0] in ("alloc", "free"), "unknown allocator operation")
            if event[0] == "alloc":
                require(len(event) >= 3, "missing allocation address")
                integer(event[1], "allocation size", 1)
                integer(event[2], "allocation address", 1)
            else:
                require(len(event) == 2, "invalid free event")
                integer(event[1], "free address", 1)
            live_delta += 1 if event[0] == "alloc" else -1
        before = integer(ret["allocator_event_count_before"], "allocator count before")
        after = integer(ret["allocator_event_count_after"], "allocator count after")
        require(after == before + len(events), "allocator event total differs")
        live_before = integer(ret["live_allocation_count_before"], "live count before")
        live_after = integer(ret["live_allocation_count_after"], "live count after")
        require(live_after == live_before + live_delta, "live allocation count differs")
        require(isinstance(report["source_sha256"], str) and
                re.fullmatch(r"[0-9a-f]{64}", report["source_sha256"]), "invalid observer digest")
        parent_file_digest_verified = False
        if "parent_report_sha256" in report["entry"]:
            claimed_digest = report["entry"]["parent_report_sha256"]
            require(isinstance(claimed_digest, str) and re.fullmatch(r"[0-9a-f]{64}", claimed_digest),
                    "invalid parent report digest")
            if parent is not None and parent_sha256 is not None:
                require(claimed_digest == parent_sha256, "parent report digest differs from supplied file")
                parent_file_digest_verified = True
        if parent is not None:
            require(type(parent["callback"]) is int and parent["callback"] == ordinal - 1 and
                    parent["return"]["returned"] is True, "parent callback differs")
            pending = boundary(parent["next_boundary"])
            require(all(pending[key] == entry[key] for key in IDENTITY), "parent boundary differs")
        return dict(report_consistent=True, returned=ordinal, next_unentered=ordinal + 1,
                    instructions=len(trace), writes=len(writes),
                    parent_file_digest_verified=parent_file_digest_verified,
                    parent_projection_verified=False)
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError("incomplete or malformed callback observation") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--returned", type=int, required=True)
    parser.add_argument("--parent", type=Path)
    args = parser.parse_args()
    try:
        parent_contents = args.parent.read_bytes() if args.parent else None
        result = check(read_report(args.report), args.returned,
                       parse_report(parent_contents) if parent_contents is not None else None,
                       parent_sha256=hashlib.sha256(parent_contents).hexdigest() if parent_contents is not None else None)
    except (OSError, ValueError, RecursionError) as error:
        parser.exit(1, f"UNVERIFIED: {error}\n")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
