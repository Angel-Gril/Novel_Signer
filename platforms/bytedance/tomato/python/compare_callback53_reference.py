"""Compare current callback-53 admission with a historical same-target report."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("admission", type=Path)
    parser.add_argument("historical", type=Path)
    args = parser.parse_args()
    admission = json.loads(args.admission.read_text(encoding="utf-8"))
    historical_root = json.loads(args.historical.read_text(encoding="utf-8"))
    historical = historical_root.get("constructor_continuation", historical_root)
    fields = {
        "wrapper_offset": historical.get("wrapper_offset"),
        "target_offset": historical.get("target_offset"),
        "instruction_observations": historical.get("instruction_observations"),
        "native_write_observations": historical.get("native_write_observations"),
        "returned": historical.get("returned"),
        "historical_stop_reason": historical.get("stop_reason"),
    }
    current = admission.get("boundary", {})
    result = {
        "current_entry_matches_historical_target": (
            current.get("wrapper_offset") == fields["wrapper_offset"]
            and current.get("target_offset") == fields["target_offset"]
        ),
        "current_callback53_return_verified": False,
        "historical_reference_only": True,
        "current_wrapper_entered": current.get("wrapper_entered"),
        "current_target_entered": current.get("target_entered"),
        "historical": fields,
    }
    print(json.dumps(result, indent=2))
    return 0 if result["current_entry_matches_historical_target"] and not result["current_callback53_return_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
