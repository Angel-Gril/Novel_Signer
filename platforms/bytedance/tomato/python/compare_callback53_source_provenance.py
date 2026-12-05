"""Show why an older same-object source record cannot be reused."""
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
    if isinstance(historical_root, dict):
        rows = historical_root["rows"]
    else:
        rows = historical_root[0]["rows"]
    row = rows[0]
    result = {
        "object_address_matches": int(current["arg1"]) == int(row["object_address"], 16),
        "current_source_address": hex(current["arg2"]),
        "historical_source_address": row["source_address"],
        "source_address_matches": hex(current["arg2"]) == row["source_address"],
        "historical_source_length": row["source_length"],
        "historical_source_sha256": row["source_sha256"],
        "current_source_bytes_exported": False,
        "historical_source_reusable": False,
        "reason": "same object address but different source allocation; current source bytes are not exported",
    }
    print(json.dumps(result, indent=2))
    return 0 if result["object_address_matches"] and not result["source_address_matches"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
