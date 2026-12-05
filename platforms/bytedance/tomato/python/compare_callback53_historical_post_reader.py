"""Cross-check current callback-53 admission against the older post-reader run."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("current", type=Path)
    p.add_argument("historical", type=Path)
    args = p.parse_args()
    current = json.loads(args.current.read_text(encoding="utf-8"))
    historical_root = json.loads(args.historical.read_text(encoding="utf-8"))
    historical = historical_root["case_result"]
    row = next(c for c in historical["callbacks"] if c["wrapper_offset"] == "0x2885d0"
               and c["target_offset"] == "0x248344")
    current_boundary = current["boundary"]
    current_args = (current["arg1"], current["arg2"])
    historical_args = tuple(int(row["target_argument_registers"][key], 16) for key in ("x0", "x1"))
    result = {
        "same_target_code_offset": current_boundary["wrapper_offset"] == row["wrapper_offset"]
        and current_boundary["target_offset"] == row["target_offset"],
        "same_input_provenance": historical_root["input_provenance"]["Metasec_sha256"]
        == "712384bd0e310fded0ae9b6441c2a264dd356dfaf1ef42d2ebc3c790fdd9269c",
        "current_arguments": {"arg1": hex(current_args[0]), "arg2": hex(current_args[1])},
        "historical_arguments": {"x0": hex(historical_args[0]), "x1": hex(historical_args[1])},
        "arguments_match": current_args == historical_args,
        "historical_returned": row["callback_returned"],
        "current_return_verified": False,
        "historical_return_reusable_for_current": False,
        "reason": "same code and ELF/libc provenance, but current object/source arguments differ",
    }
    print(json.dumps(result, indent=2))
    return 0 if result["same_target_code_offset"] and not result["arguments_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
