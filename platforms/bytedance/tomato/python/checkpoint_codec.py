"""Bounded, controller-aware Unicorn checkpoint codec for native replays."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import pickle
import struct
import zlib

MAGIC = b"UCP2\0"
CHUNK = 1 << 20


def _row(start: int, end: int, perms: int, size: int, digest: str, compressed_size: int) -> dict:
    return {"start": start, "end": end, "perms": perms, "size": size,
            "sha256": digest, "compressed_size": compressed_size}


def capture_cpu(cpu, *, controller_bound: bool, ledger_summary: dict) -> tuple[bytes, dict]:
    """Capture context and mapped bytes in independently compressed regions."""
    if not controller_bound:
        raise ValueError("controller binding is required before a runnable restore")
    context = pickle.dumps(cpu.context_save(), protocol=5)
    blocks, rows = [], []
    for start, end, perms in cpu.mem_regions():
        size, offset = end - start + 1, 0
        digest, compressor, block = hashlib.sha256(), zlib.compressobj(6), io.BytesIO()
        while offset < size:
            width = min(CHUNK, size - offset)
            data = bytes(cpu.mem_read(start + offset, width))
            digest.update(data)
            block.write(compressor.compress(data))
            offset += width
        block.write(compressor.flush())
        compressed = block.getvalue()
        blocks.append(compressed)
        rows.append(_row(start, end, perms, size, digest.hexdigest(), len(compressed)))
    header = {"format": 2, "ledger_summary": ledger_summary,
              "controller_bound_at_capture": True, "execution_after_capture": False,
              "regions": rows}
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    output = io.BytesIO()
    output.write(MAGIC + struct.pack("<I", len(header_bytes)) + header_bytes)
    output.write(struct.pack("<I", len(context)) + context)
    for block in blocks:
        output.write(struct.pack("<Q", len(block)) + block)
    compressed = output.getvalue()
    metadata = dict(header, compressed_sha256=hashlib.sha256(compressed).hexdigest(),
                    region_count=len(rows))
    return compressed, metadata


def _decode(compressed: bytes) -> tuple[dict, object, list[memoryview]]:
    view = memoryview(compressed)
    if not view.tobytes().startswith(MAGIC):
        raise ValueError("unsupported checkpoint format")
    pos = len(MAGIC)
    if pos + 4 > len(view):
        raise ValueError("truncated checkpoint header")
    header_size = struct.unpack_from("<I", view, pos)[0]
    pos += 4
    header = json.loads(bytes(view[pos:pos + header_size]))
    pos += header_size
    context_size = struct.unpack_from("<I", view, pos)[0]
    pos += 4
    context = bytes(view[pos:pos + context_size])
    pos += context_size
    blocks = []
    for row in header.get("regions", []):
        if pos + 8 > len(view):
            raise ValueError("truncated checkpoint region length")
        block_size = struct.unpack_from("<Q", view, pos)[0]
        pos += 8
        if block_size != row.get("compressed_size") or pos + block_size > len(view):
            raise ValueError("checkpoint region size differs")
        blocks.append(view[pos:pos + block_size])
        pos += block_size
    if pos != len(view):
        raise ValueError("checkpoint has trailing bytes")
    return header, pickle.loads(context), blocks


def _decompressed_chunks(block: memoryview):
    decompressor = zlib.decompressobj()
    pending = block
    while pending:
        chunk = decompressor.decompress(pending, CHUNK)
        if chunk:
            yield chunk
        pending = decompressor.unconsumed_tail
        if not pending:
            break
    tail = decompressor.flush()
    if tail:
        yield tail


def _verify_regions(header: dict, blocks: list[memoryview]) -> None:
    rows = header.get("regions")
    if not isinstance(rows, list) or len(rows) != len(blocks):
        raise ValueError("checkpoint region count differs")
    for row, block in zip(rows, blocks, strict=True):
        digest, size = hashlib.sha256(), 0
        for chunk in _decompressed_chunks(block):
            digest.update(chunk)
            size += len(chunk)
        if size != row["size"] or digest.hexdigest() != row["sha256"]:
            raise ValueError("checkpoint region digest or size differs")


def restore_cpu(cpu, compressed: bytes, *, controller_bound: bool) -> dict:
    """Restore bytes/context only after the caller supplies live bindings."""
    if not controller_bound:
        raise ValueError("refusing restore without allocator/JNI controller binding")
    header, context, blocks = _decode(compressed)
    _verify_regions(header, blocks)
    existing = list(cpu.mem_regions())
    mapped_regions = 0
    for row, block in zip(header["regions"], blocks, strict=True):
        overlaps = [(start, end) for start, end, _ in existing
                    if start <= row["end"] and row["start"] <= end]
        covers = [(start, end) for start, end in overlaps
                  if start <= row["start"] and row["end"] <= end]
        if overlaps and not covers:
            raise ValueError("checkpoint region partially overlaps an existing mapping")
        if not covers:
            cpu.mem_map(row["start"], row["size"], row["perms"])
            existing.append((row["start"], row["end"], row["perms"]))
            mapped_regions += 1
        address = row["start"]
        for chunk in _decompressed_chunks(block):
            if chunk:
                cpu.mem_write(address, chunk)
                address += len(chunk)
    cpu.context_restore(context)
    return {"region_count": len(header["regions"]), "mapped_regions": mapped_regions, "restored": True,
            "execution_after_restore": False}


def verify_checkpoint(compressed: bytes, metadata: dict) -> dict:
    """Preflight a checkpoint without binding or executing a controller."""
    actual = hashlib.sha256(compressed).hexdigest()
    if metadata.get("compressed_sha256") and actual != metadata["compressed_sha256"]:
        raise ValueError("checkpoint compressed digest differs")
    header, _, blocks = _decode(compressed)
    if header.get("format") != metadata.get("format") or header.get("regions") != metadata.get("regions"):
        raise ValueError("checkpoint metadata differs")
    _verify_regions(header, blocks)
    return {"valid": True, "compressed_sha256": actual, "region_count": len(blocks),
            "controller_required": True, "execution_performed": False}


def write_checkpoint(path: Path, compressed: bytes, metadata: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(compressed)
    path.with_suffix(path.suffix + ".json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
