"""Verify the current callback-53 admission boundary without target execution."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path


EXPECTED = {
    "cursor_offset": "0x10bad8",
    "wrapper_offset": "0x2885d0",
    "target_offset": "0x248344",
}


def validate(report: dict) -> dict:
    boundary = report.get("boundary")
    if not isinstance(boundary, dict):
        raise ValueError("missing boundary")
    for key, value in EXPECTED.items():
        if boundary.get(key) != value:
            raise ValueError(f"callback-53 {key} differs")
    for key in ("VM_callback_executed", "wrapper_entered", "target_entered"):
        if boundary.get(key) is not False:
            raise ValueError(f"callback-53 {key} must be false at admission")
    if report.get("return") is not None or report.get("returned") is True:
        raise ValueError("admission report contains a current return claim")
    if report.get("historical_return") is not None:
        raise ValueError("historical return must remain in a separate report")
    return {
        "admission_verified": True,
        "cursor_offset": boundary["cursor_offset"],
        "wrapper_offset": boundary["wrapper_offset"],
        "target_offset": boundary["target_offset"],
        "current_return_verified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    print(json.dumps(validate(json.loads(args.report.read_text(encoding="utf-8"))), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
