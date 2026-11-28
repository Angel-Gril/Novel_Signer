"""Check a one-callback transition between two saved VM reports."""

import argparse
import json
import math
from pathlib import Path


ENTRY_FLAGS = ("VM_callback_executed", "wrapper_entered", "target_entered")
IDENTITY = ("callsite_offset", "cursor_offset", "wrapper_offset", "target_offset")


def read_report(path):
    def unique_fields(pairs):
        fields = {}
        for key, value in pairs:
            if key in fields:
                raise ValueError("report contains a duplicate JSON field")
            fields[key] = value
        return fields

    def reject_constant(value):
        raise ValueError("report contains a non-standard JSON number")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("report contains a number outside the finite float range")
        return number

    return json.loads(path.read_bytes(), object_pairs_hook=unique_fields,
                      parse_constant=reject_constant, parse_float=finite_float)


def boundary(window):
    has_completed_callbacks = bool(window["executed_VM_callbacks"])
    if "callback_returned" in window and window["callback_returned"] is not has_completed_callbacks:
        raise ValueError("callback_returned disagrees with the completed callback count")
    following = window["next_VM_callback_before_execution"]
    if window["stop_reason"] != "next_VM_callback_before_execution":
        raise ValueError("report stopped for a different reason")
    if any(following.get(key) is not False for key in ENTRY_FLAGS):
        raise ValueError("next callback is entered or its entry status is missing")
    if not all(isinstance(following.get(key), str) and following[key] for key in IDENTITY):
        raise ValueError("next callback identity is incomplete")
    if window["stop_PC"] != "main:" + following["callsite_offset"]:
        raise ValueError("next callback callsite differs from stop PC")
    return following


def check(previous, candidate, ordinal):
    before = previous["post_constructor_window"]
    after = candidate["post_constructor_window"]
    prior = before["executed_VM_callbacks"]
    ledger = after["executed_VM_callbacks"]
    if not isinstance(prior, list) or not isinstance(ledger, list):
        raise ValueError("expected a callback ledger in each report")
    if ordinal < 1 or len(prior) != ordinal - 1:
        raise ValueError(f"baseline records {len(prior)} callbacks, expected {ordinal - 1}")
    if len(ledger) != ordinal:
        raise ValueError(f"candidate records {len(ledger)} callbacks, expected {ordinal}")
    if json.dumps(ledger[:-1], sort_keys=True) != json.dumps(prior, sort_keys=True):
        raise ValueError("earlier callback records changed")
    for position, record in enumerate(ledger, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"callback {position} is not a record")
        for key in ENTRY_FLAGS:
            if record.get(key) is not True:
                raise ValueError(f"callback {position} has an unconfirmed {key} flag")
        if not any(key in record for key in ("returned", "wrapper_returned_to_VM")):
            raise ValueError(f"callback {position} is missing return evidence")
        for key in ("returned", "wrapper_returned_to_VM"):
            if key in record and record[key] is not True:
                raise ValueError(f"callback {position} has an unconfirmed {key} flag")
    expected = boundary(before)
    completed = ledger[-1]
    if any(completed.get(key) != expected[key] for key in IDENTITY):
        raise ValueError("last callback differs from the pending callback in the baseline")
    if any(completed.get(key) is not True for key in (*ENTRY_FLAGS, "wrapper_returned_to_VM")):
        raise ValueError("last callback entry or return is unconfirmed")
    following = boundary(after)
    if all(following[key] == expected[key] for key in IDENTITY):
        raise ValueError("report does not distinguish the next boundary from the prior boundary")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path, help="report stopped before the requested callback")
    parser.add_argument("candidate", type=Path, help="report to check for the return and following boundary")
    parser.add_argument("--returned", type=int, required=True, help="expected ordinal of the returned callback")
    args = parser.parse_args()
    try:
        check(read_report(args.previous), read_report(args.candidate), args.returned)
    except RecursionError:
        parser.exit(1, "UNVERIFIED: report nesting exceeds supported depth\n")
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(1, f"UNVERIFIED: {error}\n")
    print(f"report_consistent=true returned={args.returned} next_unentered={args.returned + 1}")


if __name__ == "__main__":
    main()
