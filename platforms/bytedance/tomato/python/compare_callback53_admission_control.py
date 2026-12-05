"""Check public callback-53 admission fields against independent controls."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("admission", type=Path)
    p.add_argument("control", type=Path)
    args = p.parse_args()
    admission = json.loads(args.admission.read_text(encoding="utf-8"))
    control = json.loads(args.control.read_text(encoding="utf-8"))
    boundary = admission["boundary"]
    checks = {
        "wrapper_offset_matches": boundary["wrapper_offset"] == control["wrapper_offset"],
        "target_offset_matches": boundary["target_offset"] == control["target_offset"],
        "object_address_matches": hex(admission["arg1"]) == control["object_address"],
        "source_address_matches": hex(admission["arg2"]) == control["source_address"],
        "source_length_controlled": control["source_length"] == 32,
        "allocation_size_controlled": control["allocation_request_bytes"] == 33,
        "write_count_controlled": control["native_write_count"] == 10,
        "current_return_verified": False,
        "synthetic_bytes_isolated": "synthetic" in control["limitation"],
    }
    if not all(checks.values()):
        raise SystemExit(json.dumps(checks, indent=2))
    print(json.dumps({"admission_control_alignment": True, **checks}, indent=2))


if __name__ == "__main__":
    main()
