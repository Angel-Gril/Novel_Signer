"""Check a one-callback transition between two saved VM reports."""

import argparse
from decimal import Decimal, InvalidOperation
import json
import math
from pathlib import Path


ENTRY_FLAGS = ("VM_callback_executed", "wrapper_entered", "target_entered")
RETURN_FLAGS = ("returned", "wrapper_returned_to_VM")
IDENTITY = ("callsite_offset", "cursor_offset", "wrapper_offset", "target_offset")
ARGUMENT_FLAGS = tuple(
    f"arg{index}_{observation}"
    for index in (1, 2)
    for observation in ("is_mapped", "is_tracked_allocation", "aliases_retained_state",
                        "matches_constructed_object", "matches_constructed_payload")
)


def read_report(path):
    """Read JSON with exact decimal values and reject ambiguous input."""
    return parse_report(path.read_bytes())


def parse_report(contents):
    """Decode captured JSON bytes using the same strict report rules."""
    def unique_fields(pairs):
        fields = {}
        for key, value in pairs:
            if key in fields:
                raise ValueError("report contains a duplicate JSON field")
            fields[key] = value
        return fields

    def reject_constant(value):
        raise ValueError("report contains a non-standard JSON number")

    def finite_decimal(value):
        # Keep the existing overflow guard; compare the exact decimal, not this float.
        if not math.isfinite(float(value)):
            raise ValueError("report contains a number outside the finite float range")
        try:
            number = Decimal(value)
        except InvalidOperation as error:
            raise ValueError("report decimal exponent exceeds supported range") from error
        if not number.is_finite():
            raise ValueError("report decimal exponent exceeds supported range")
        return number

    return json.loads(contents, object_pairs_hook=unique_fields,
                      parse_constant=reject_constant, parse_float=finite_decimal)


def same_json(left, right):
    """Compare decoded values without merging scalar types or signed zero."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return (left.keys() == right.keys()
                and all(same_json(left[key], right[key]) for key in left))
    if isinstance(left, list):
        return len(left) == len(right) and all(same_json(a, b) for a, b in zip(left, right))
    if isinstance(left, Decimal):
        return (left.is_finite() and right.is_finite()
                and left == right and left.is_signed() == right.is_signed())
    if isinstance(left, float):
        return (math.isfinite(left) and math.isfinite(right)
                and left == right and math.copysign(1, left) == math.copysign(1, right))
    return left == right


def boundary(window):
    has_completed_callbacks = bool(window["executed_VM_callbacks"])
    if "callback_returned" in window and window["callback_returned"] is not has_completed_callbacks:
        raise ValueError("callback_returned disagrees with the completed callback count")
    following = window["next_VM_callback_before_execution"]
    if window["stop_reason"] != "next_VM_callback_before_execution":
        raise ValueError("report stopped for a different reason")
    if any(following.get(key) is not False for key in ENTRY_FLAGS):
        raise ValueError("next callback is entered or its entry status is missing")
    for key in RETURN_FLAGS:
        if key in following and following[key] is not False:
            raise ValueError(f"unentered callback has inconsistent {key} flag")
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
    if not same_json(ledger[:-1], prior):
        raise ValueError("earlier callback records changed")
    for position, record in enumerate(ledger, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"callback {position} is not a record")
        for key in ENTRY_FLAGS:
            if record.get(key) is not True:
                raise ValueError(f"callback {position} has an unconfirmed {key} flag")
        if not any(key in record for key in RETURN_FLAGS):
            raise ValueError(f"callback {position} is missing return evidence")
        for key in RETURN_FLAGS:
            if key in record and record[key] is not True:
                raise ValueError(f"callback {position} has an unconfirmed {key} flag")
    expected = boundary(before)
    completed = ledger[-1]
    if any(completed.get(key) != expected[key] for key in IDENTITY):
        raise ValueError("last callback differs from the pending callback in the baseline")
    for key in ARGUMENT_FLAGS:
        if key in expected and (type(expected[key]) is not bool or completed.get(key) is not expected[key]):
            raise ValueError(f"last callback has inconsistent entry evidence for {key}")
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
