"""Bounded, controller-aware Unicorn checkpoint codec for native replays."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import pickle
import zlib


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    perms: int
    data: bytes

    def as_json(self) -> dict:
        return {"start": self.start, "end": self.end, "perms": self.perms,
                "size": len(self.data), "sha256": hashlib.sha256(self.data).hexdigest()}


def capture_cpu(cpu, *, controller_bound: bool, ledger_summary: dict) -> tuple[bytes, dict]:
    """Capture CPU context and mapped bytes; never executes the target."""
    if not controller_bound:
        raise ValueError("controller binding is required before a runnable restore")
    regions = []
    for start, end, perms in cpu.mem_regions():
        data = bytes(cpu.mem_read(start, end - start + 1))
        regions.append(Region(start, end, perms, data))
    payload = pickle.dumps({"context": cpu.context_save(), "regions": regions}, protocol=5)
    compressed = zlib.compress(payload, 9)
    meta = {
        "format": 1,
        "compressed_sha256": hashlib.sha256(compressed).hexdigest(),
        "region_count": len(regions),
        "regions": [r.as_json() for r in regions],
        "ledger_summary": ledger_summary,
        "controller_bound_at_capture": True,
        "execution_after_capture": False,
    }
    return compressed, meta


def restore_cpu(cpu, compressed: bytes, *, controller_bound: bool) -> dict:
    """Restore bytes/context only after the caller supplies live bindings."""
    if not controller_bound:
        raise ValueError("refusing restore without allocator/JNI controller binding")
    payload = pickle.loads(zlib.decompress(compressed))
    existing = list(cpu.mem_regions())
    mapped_regions = 0
    for region in payload["regions"]:
        overlaps = [
            (start, end, perms) for start, end, perms in existing
            if start <= region.end and region.start <= end
        ]
        covers = [
            (start, end, perms) for start, end, perms in overlaps
            if start <= region.start and region.end <= end
        ]
        if covers:
            # A controller may have installed the same image/stack mapping.
            # Reuse it; mem_map on an existing range is unsafe and can fail.
            pass
        elif overlaps:
            raise ValueError("checkpoint region partially overlaps an existing mapping")
        else:
            cpu.mem_map(region.start, len(region.data), region.perms)
            existing.append((region.start, region.end, region.perms))
            mapped_regions += 1
        cpu.mem_write(region.start, region.data)
    cpu.context_restore(payload["context"])
    return {"region_count": len(payload["regions"]), "mapped_regions": mapped_regions, "restored": True,
            "execution_after_restore": False}


def write_checkpoint(path: Path, compressed: bytes, metadata: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(compressed)
    path.with_suffix(path.suffix + ".json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
