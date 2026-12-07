"""Bounded, controller-aware Unicorn checkpoint codec for native replays."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import pickle
import struct
import zlib
from dataclasses import dataclass

MAGIC = b"UCP2\0"
CHUNK = 1 << 20
MAX_HEADER = 16 << 20
MAX_CONTEXT = 64 << 20
MAX_CONTROLLER_STATE = 16 << 20
MAX_ROLLBACK_BYTES = 64 << 20
MAX_REGIONS = 4096
MAX_REGION_SIZE = 1 << 32
MAX_TOTAL_REGION_SIZE = 1 << 34


def _canonical_digest(value: object) -> str:
    """Digest JSON state without retaining another serialized copy."""
    try:
        encoded = json.dumps(value, separators=(",", ":"), sort_keys=True,
                             ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("checkpoint controller state must be JSON serializable") from exc
    return hashlib.sha256(encoded).hexdigest()


def _canonical_mapping(value: object, label: str, *, limit: int = MAX_HEADER) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"controller {label} must be a dictionary")
    try:
        encoded = json.dumps(value, separators=(",", ":"), sort_keys=True,
                             ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"controller {label} must be JSON serializable") from exc
    if len(encoded) > limit:
        raise ValueError(f"controller {label} is too large")
    return json.loads(encoded)


def _canonical_json(value: object, label: str, *, limit: int) -> bytes:
    try:
        encoded = json.dumps(value, separators=(",", ":"), sort_keys=True,
                             ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"controller {label} must be JSON serializable") from exc
    if len(encoded) > limit:
        raise ValueError(f"controller {label} is too large")
    return encoded


def _controller_value(controller: object, names: tuple[str, ...], label: str):
    for name in names:
        if not hasattr(controller, name):
            continue
        value = getattr(controller, name)
        value = value() if callable(value) else value
        return value
    raise ValueError(f"controller must expose {label}")


def _controller_snapshot(controller: object) -> tuple[str, str, dict, dict]:
    """Read the small live state needed to bind a native checkpoint.

    The codec deliberately does not pickle this object.  A controller must
    expose a stable version, an optional identity, and callable/property
    accessors for its current ledger summary and execution boundary.
    """
    if controller is None:
        raise ValueError("an explicit controller is required")
    version = _controller_value(controller, ("checkpoint_version",), "checkpoint_version")
    identity = _controller_value(controller, ("checkpoint_identity",), "checkpoint_identity") \
        if hasattr(controller, "checkpoint_identity") else (
            f"{type(controller).__module__}.{type(controller).__qualname__}")
    ledger = _controller_value(controller,
                               ("checkpoint_ledger_summary", "ledger_summary"),
                               "checkpoint_ledger_summary")
    boundary = _controller_value(controller,
                                 ("checkpoint_boundary", "boundary"),
                                 "checkpoint_boundary")
    if not isinstance(version, str) or not version:
        raise ValueError("controller checkpoint_version must be a non-empty string")
    if not isinstance(identity, str) or not identity:
        raise ValueError("controller checkpoint_identity must be a non-empty string")
    if not isinstance(ledger, dict) or not isinstance(boundary, dict):
        raise ValueError("controller ledger summary and boundary must be dictionaries")
    # Round-trip through JSON to ensure later comparisons cannot depend on a
    # mutable/custom mapping implementation, while bounding retained state.
    return identity, version, _canonical_mapping(ledger, "ledger summary"), _canonical_mapping(boundary, "boundary")


def _controller_state_interface(controller: object) -> tuple[str, object, object]:
    schema = _controller_value(controller, ("checkpoint_state_schema",),
                               "checkpoint_state_schema")
    exporter = getattr(controller, "checkpoint_export_state", None)
    importer = getattr(controller, "checkpoint_import_state", None)
    if not isinstance(schema, str) or not schema:
        raise ValueError("controller checkpoint_state_schema must be a non-empty string")
    if not callable(exporter) or not callable(importer):
        raise ValueError("controller must expose checkpoint state export/import")
    return schema, exporter, importer


def _export_controller_state(controller: object) -> tuple[str, bytes, bytes]:
    schema, exporter, _ = _controller_state_interface(controller)
    state = _canonical_mapping(exporter(), "state", limit=MAX_CONTROLLER_STATE)
    raw = _canonical_json(state, "state", limit=MAX_CONTROLLER_STATE)
    compressed = zlib.compress(raw, 6)
    if len(compressed) > MAX_CONTROLLER_STATE:
        raise ValueError("controller state compressed form is too large")
    return schema, raw, compressed


def _controller_state_present(header: dict) -> bool:
    return header.get("controller_state_serialized", False) is True


def _load_controller_state(header: dict, compressed: bytes | None) -> dict | None:
    if not _controller_state_present(header):
        if compressed is not None:
            raise ValueError("checkpoint contains unexpected controller state")
        return None
    if compressed is None:
        raise ValueError("checkpoint controller state is missing")
    expected_size = header.get("controller_state_size")
    expected_compressed_size = header.get("controller_state_compressed_size")
    if (not isinstance(expected_size, int) or expected_size < 0
            or expected_size > MAX_CONTROLLER_STATE
            or not isinstance(expected_compressed_size, int)
            or expected_compressed_size != len(compressed)):
        raise ValueError("checkpoint controller state size is invalid")
    raw = b"".join(_decompressed_chunks(memoryview(compressed), expected_size))
    if hashlib.sha256(raw).hexdigest() != header.get("controller_state_sha256"):
        raise ValueError("checkpoint controller state digest differs")
    try:
        state = json.loads(raw)
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("checkpoint controller state is invalid") from exc
    return _canonical_mapping(state, "state", limit=MAX_CONTROLLER_STATE)


@dataclass(frozen=True)
class ControllerBinding:
    """Opaque result of the preflight controller binding phase."""

    controller: object
    checkpoint_sha256: str
    controller_identity: str
    controller_version: str
    ledger_sha256: str
    boundary_sha256: str


def _header_controller(header: dict) -> dict:
    controller = header.get("controller")
    if not isinstance(controller, dict):
        raise ValueError("checkpoint is missing controller binding metadata")
    for key in ("identity", "version", "ledger_sha256", "boundary_sha256"):
        if not isinstance(controller.get(key), str) or not controller[key]:
            raise ValueError("checkpoint controller binding metadata is incomplete")
    return controller


def _validate_controller_metadata(header: dict) -> dict:
    if header.get("controller_bound_at_capture") is not True:
        raise ValueError("checkpoint was not captured with a controller binding")
    if header.get("controller_restore_required") is not True:
        raise ValueError("checkpoint does not require controller restore")
    if header.get("execution_after_capture") is not False:
        raise ValueError("checkpoint execution state is not restorable")
    state_present = header.get("controller_state_serialized", False)
    if not isinstance(state_present, bool):
        raise ValueError("checkpoint controller state flag is invalid")
    if header.get("controller_state_restored", False) is not False:
        raise ValueError("checkpoint controller state restore is unsupported")
    if state_present:
        if header.get("format") != 3:
            raise ValueError("controller state requires checkpoint format 3")
        schema = header.get("controller_state_schema")
        digest = header.get("controller_state_sha256")
        size = header.get("controller_state_size")
        compressed_size = header.get("controller_state_compressed_size")
        if (not isinstance(schema, str) or not schema
                or not isinstance(digest, str) or len(digest) != 64
                or not isinstance(size, int) or not 0 <= size <= MAX_CONTROLLER_STATE
                or not isinstance(compressed_size, int) or compressed_size < 0
                or compressed_size > MAX_CONTROLLER_STATE):
            raise ValueError("checkpoint controller state metadata is invalid")
        if header.get("resumable") is not True:
            raise ValueError("checkpoint with controller state must be resumable")
    elif header.get("resumable", False) is not False:
        raise ValueError("checkpoint is marked resumable without controller state")
    controller = _header_controller(header)
    ledger = header.get("ledger_summary")
    boundary = header.get("boundary")
    if controller["ledger_sha256"] != _canonical_digest(ledger):
        raise ValueError("checkpoint ledger digest differs")
    if controller["boundary_sha256"] != _canonical_digest(boundary):
        raise ValueError("checkpoint boundary digest differs")
    return controller


def _row(start: int, end: int, perms: int, size: int, digest: str, compressed_size: int) -> dict:
    return {"start": start, "end": end, "perms": perms, "size": size,
            "sha256": digest, "compressed_size": compressed_size}


def capture_cpu(cpu, *, controller: object | None = None,
                ledger_summary: dict | None = None,
                boundary: dict | None = None,
                controller_bound: bool | None = None,
                include_controller_state: bool = False) -> tuple[bytes, dict]:
    """Capture CPU pages plus the controller state required for a later restore.

    ``controller_bound`` is retained as a compatibility keyword, but a bool is
    not sufficient to produce a resumable checkpoint.  Callers must provide a
    live controller exposing the accessors documented by
    :func:`_controller_snapshot`.
    """
    if controller is None:
        raise ValueError("an explicit controller is required to capture a checkpoint")
    if controller_bound is False:
        raise ValueError("controller binding is required before a runnable restore")
    identity, version, live_ledger, live_boundary = _controller_snapshot(controller)
    if ledger_summary is not None and ledger_summary != live_ledger:
        raise ValueError("supplied ledger summary differs from the bound controller")
    if boundary is not None and boundary != live_boundary:
        raise ValueError("supplied boundary differs from the bound controller")
    ledger_summary, boundary = live_ledger, live_boundary
    state_schema = None
    state_raw = state_compressed = None
    if include_controller_state:
        state_schema, state_raw, state_compressed = _export_controller_state(controller)
        post_identity, post_version, post_ledger, post_boundary = _controller_snapshot(controller)
        if (post_identity != identity or post_version != version
                or post_ledger != live_ledger or post_boundary != live_boundary):
            raise ValueError("controller changed during state export")
    context = pickle.dumps(cpu.context_save(), protocol=5)
    if len(context) > MAX_CONTEXT:
        raise ValueError("checkpoint context is too large")
    blocks, rows = [], []
    regions = list(cpu.mem_regions())
    if len(regions) > MAX_REGIONS:
        raise ValueError("checkpoint region count is invalid")
    total_region_size = 0
    for start, end, perms in regions:
        size, offset = end - start + 1, 0
        total_region_size += size
        if (start < 0 or end < start or size > MAX_REGION_SIZE
                or total_region_size > MAX_TOTAL_REGION_SIZE):
            raise ValueError("checkpoint region bounds are invalid")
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
    final_identity, final_version, final_ledger, final_boundary = _controller_snapshot(controller)
    if (final_identity != identity or final_version != version
            or final_ledger != live_ledger or final_boundary != live_boundary):
        raise ValueError("controller changed during CPU capture")
    header = {"format": 3 if state_compressed is not None else 2,
              "ledger_summary": ledger_summary, "boundary": boundary,
              "controller": {
                  "identity": identity, "version": version,
                  "ledger_sha256": _canonical_digest(ledger_summary),
                  "boundary_sha256": _canonical_digest(boundary),
              },
              "controller_bound_at_capture": True,
              "controller_restore_required": True,
              "controller_state_serialized": state_compressed is not None,
              "controller_state_restored": False,
              "resumable": state_compressed is not None,
              "execution_after_capture": False,
              "regions": rows}
    if state_compressed is not None:
        header.update({"controller_state_schema": state_schema,
                       "controller_state_sha256": hashlib.sha256(state_raw).hexdigest(),
                       "controller_state_size": len(state_raw),
                       "controller_state_compressed_size": len(state_compressed)})
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    if len(header_bytes) > MAX_HEADER:
        raise ValueError("checkpoint header is too large")
    output = io.BytesIO()
    output.write(MAGIC + struct.pack("<I", len(header_bytes)) + header_bytes)
    output.write(struct.pack("<I", len(context)) + context)
    if state_compressed is not None:
        output.write(struct.pack("<Q", len(state_compressed)) + state_compressed)
    for block in blocks:
        output.write(struct.pack("<Q", len(block)) + block)
    compressed = output.getvalue()
    metadata = dict(header, compressed_sha256=hashlib.sha256(compressed).hexdigest(),
                    region_count=len(rows))
    return compressed, metadata


def _decode(compressed: bytes, *, load_context: bool = True) -> tuple[dict, object, list[memoryview], bytes | None]:
    view = memoryview(compressed)
    if bytes(view[:len(MAGIC)]) != MAGIC:
        raise ValueError("unsupported checkpoint format")
    pos = len(MAGIC)
    if pos + 4 > len(view):
        raise ValueError("truncated checkpoint header")
    header_size = struct.unpack_from("<I", view, pos)[0]
    pos += 4
    if header_size > MAX_HEADER or header_size > len(view) - pos:
        raise ValueError("checkpoint header size is invalid")
    try:
        header = json.loads(bytes(view[pos:pos + header_size]))
    except (TypeError, ValueError, UnicodeDecodeError) as exc:
        raise ValueError("checkpoint header is invalid") from exc
    pos += header_size
    if not isinstance(header, dict) or header.get("format") not in (2, 3):
        raise ValueError("unsupported checkpoint format")
    rows = header.get("regions")
    if not isinstance(rows, list) or len(rows) > MAX_REGIONS:
        raise ValueError("checkpoint region count is invalid")
    if pos + 4 > len(view):
        raise ValueError("truncated checkpoint context length")
    context_size = struct.unpack_from("<I", view, pos)[0]
    pos += 4
    if context_size > MAX_CONTEXT or context_size > len(view) - pos:
        raise ValueError("checkpoint context size is invalid")
    context = bytes(view[pos:pos + context_size])
    pos += context_size
    state_blob = None
    if header.get("controller_state_serialized", False):
        if header.get("format") != 3 or pos + 8 > len(view):
            raise ValueError("truncated checkpoint controller state length")
        state_size = struct.unpack_from("<Q", view, pos)[0]
        pos += 8
        if (state_size > MAX_CONTROLLER_STATE or state_size != header.get("controller_state_compressed_size")
                or state_size > len(view) - pos):
            raise ValueError("checkpoint controller state size is invalid")
        state_blob = bytes(view[pos:pos + state_size])
        pos += state_size
    blocks = []
    intervals = []
    total_region_size = 0
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("checkpoint region metadata is invalid")
        try:
            start, end, size, compressed_size = (int(row[key]) for key in
                                                  ("start", "end", "size", "compressed_size"))
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("checkpoint region metadata is invalid") from exc
        total_region_size += size
        if (start < 0 or end < start or size != end - start + 1
                or size > MAX_REGION_SIZE or total_region_size > MAX_TOTAL_REGION_SIZE
                or compressed_size < 0):
            raise ValueError("checkpoint region bounds are invalid")
        intervals.append((start, end))
        if pos + 8 > len(view):
            raise ValueError("truncated checkpoint region length")
        block_size = struct.unpack_from("<Q", view, pos)[0]
        pos += 8
        if block_size != compressed_size or block_size > len(view) - pos:
            raise ValueError("checkpoint region size differs")
        blocks.append(view[pos:pos + block_size])
        pos += block_size
    previous_end = -1
    for start, end in sorted(intervals):
        if start <= previous_end:
            raise ValueError("checkpoint regions overlap")
        previous_end = end
    if pos != len(view):
        raise ValueError("checkpoint has trailing bytes")
    if not load_context:
        return header, context, blocks, state_blob
    restored_context = _load_context(context)
    return header, restored_context, blocks, state_blob


def _load_context(context: bytes):
    try:
        return pickle.loads(context)
    except (AttributeError, EOFError, ImportError, IndexError, pickle.UnpicklingError,
            TypeError, ValueError) as exc:
        raise ValueError("checkpoint context is invalid") from exc


def _decompressed_chunks(block: memoryview, expected_size: int | None = None):
    decompressor = zlib.decompressobj()
    pending = block
    produced = 0
    try:
        while pending or not decompressor.eof:
            chunk = decompressor.decompress(pending, CHUNK)
            if chunk:
                produced += len(chunk)
                if expected_size is not None and produced > expected_size:
                    raise ValueError("checkpoint region expands beyond declared size")
                yield chunk
            pending = decompressor.unconsumed_tail
            if not pending and not decompressor.eof and not chunk:
                # No input and no progress means the stream is truncated.
                raise ValueError("checkpoint region compression is truncated")
            if not pending and decompressor.eof:
                break
    except zlib.error as exc:
        raise ValueError("checkpoint region compression is invalid") from exc
    if not decompressor.eof or decompressor.unused_data:
        raise ValueError("checkpoint region has an incomplete or trailing zlib stream")
    if expected_size is not None and produced != expected_size:
        raise ValueError("checkpoint region size differs")


def _verify_regions(header: dict, blocks: list[memoryview]) -> None:
    rows = header.get("regions")
    if not isinstance(rows, list) or len(rows) != len(blocks):
        raise ValueError("checkpoint region count differs")
    for row, block in zip(rows, blocks, strict=True):
        digest, size = hashlib.sha256(), 0
        for chunk in _decompressed_chunks(block, int(row["size"])):
            digest.update(chunk)
            size += len(chunk)
        if size != row["size"] or digest.hexdigest() != row["sha256"]:
            raise ValueError("checkpoint region digest or size differs")


def _preflight_mappings(cpu, rows: list[dict]) -> tuple[list[tuple[int, int, int]], int]:
    """Validate mapping compatibility without changing the Unicorn instance.

    The restore path may import controller state, which can mutate the live
    controller.  Perform every mapping overlap/permission check first and
    simulate newly mapped rows locally so an eventual mapping error cannot
    leave the controller partially restored.
    """
    existing = list(cpu.mem_regions())
    mapped_regions = 0
    for row in rows:
        overlaps = [(start, end, perms) for start, end, perms in existing
                    if start <= row["end"] and row["start"] <= end]
        covers = [(start, end, perms) for start, end, perms in overlaps
                  if start <= row["start"] and row["end"] <= end]
        if overlaps and not covers:
            raise ValueError("checkpoint region partially overlaps an existing mapping")
        if covers and any(perms != row["perms"] for _, _, perms in covers):
            raise ValueError("checkpoint region permissions differ from existing mapping")
        if not covers:
            existing.append((row["start"], row["end"], row["perms"]))
            mapped_regions += 1
    return existing, mapped_regions


def _capture_rollback_plan(cpu, rows: list[dict]) -> tuple[object, list[tuple[int, bytearray]], int]:
    """Capture bounded state needed to make an in-place restore reversible.

    Checkpoint rows that are fully covered by an existing Unicorn mapping will
    overwrite live bytes.  Keep those bytes, and the pre-restore CPU context,
    before importing controller state or writing any checkpoint data.  The
    bound prevents a restore from allocating an unbounded second address-space
    snapshot; callers must use a fresh mapping for larger in-place restores.
    """
    context = cpu.context_save()
    existing = list(cpu.mem_regions())
    snapshots: list[tuple[int, bytes]] = []
    total = 0
    for row in rows:
        overlaps = [(start, end, perms) for start, end, perms in existing
                    if start <= row["end"] and row["start"] <= end]
        covers = [(start, end, perms) for start, end, perms in overlaps
                  if start <= row["start"] and row["end"] <= end]
        if not covers:
            continue
        size = int(row["size"])
        total += size
        if total > MAX_ROLLBACK_BYTES:
            raise ValueError("existing checkpoint mappings exceed rollback limit")
        data = bytearray()
        offset = 0
        while offset < size:
            width = min(CHUNK, size - offset)
            data.extend(bytes(cpu.mem_read(row["start"] + offset, width)))
            offset += width
        # Retain the bytearray directly; converting it to bytes here would
        # briefly double the rollback snapshot's peak memory usage.
        snapshots.append((row["start"], data))
    return context, snapshots, total


def _rollback_cpu(cpu, context: object, snapshots: list[tuple[int, bytes | bytearray]]) -> None:
    """Restore pre-restore bytes and CPU context after a failed transaction."""
    try:
        for address, data in snapshots:
            offset = 0
            while offset < len(data):
                width = min(CHUNK, len(data) - offset)
                cpu.mem_write(address + offset, data[offset:offset + width])
                offset += width
        cpu.context_restore(context)
    except Exception as exc:
        raise ValueError("CPU restore rollback failed") from exc


def bind_controller(compressed: bytes, controller: object, *, metadata: dict | None = None) -> ControllerBinding:
    """Perform the controller phase of restore and return a validated binding.

    This phase has no Unicorn side effects.  It checks that the live allocator /
    JNI controller is the same implementation version and that its current
    ledger and execution boundary are exactly those captured in the file.
    """
    if metadata is not None:
        actual = hashlib.sha256(compressed).hexdigest()
        expected = metadata.get("compressed_sha256")
        if expected and expected != actual:
            raise ValueError("checkpoint compressed digest differs")
    header, _, blocks, state_blob = _decode(compressed, load_context=False)
    _validate_controller_metadata(header)
    _verify_regions(header, blocks)
    _load_controller_state(header, state_blob)
    identity, version, ledger, boundary = _controller_snapshot(controller)
    expected = _header_controller(header)
    if expected["identity"] != identity:
        raise ValueError("controller identity differs from checkpoint")
    if expected["version"] != version:
        raise ValueError("controller version differs from checkpoint")
    if _controller_state_present(header):
        schema, _, _ = _controller_state_interface(controller)
        if schema != header.get("controller_state_schema"):
            raise ValueError("controller state schema differs from checkpoint")
    else:
        if expected["ledger_sha256"] != _canonical_digest(ledger):
            raise ValueError("controller ledger differs from checkpoint")
        if expected["boundary_sha256"] != _canonical_digest(boundary):
            raise ValueError("controller boundary differs from checkpoint")
        if ledger != header.get("ledger_summary") or boundary != header.get("boundary"):
            raise ValueError("checkpoint controller metadata is internally inconsistent")
    return ControllerBinding(controller, hashlib.sha256(compressed).hexdigest(),
                             identity, version, expected["ledger_sha256"],
                             expected["boundary_sha256"])


def restore_cpu(cpu, compressed: bytes, *, controller: object | ControllerBinding | None = None,
                metadata: dict | None = None, controller_bound: bool | None = None,
                restore_controller_state: bool = False) -> dict:
    """Restore bytes/context after explicit controller binding.

    A boolean ``controller_bound=True`` is rejected because it cannot prove
    that allocator/JNI Python state belongs to this checkpoint.
    """
    if controller_bound is False:
        raise ValueError("refusing restore without allocator/JNI controller binding")
    checkpoint_sha256 = hashlib.sha256(compressed).hexdigest()
    if metadata is not None and metadata.get("compressed_sha256") not in (None, checkpoint_sha256):
        raise ValueError("checkpoint compressed digest differs")
    if isinstance(controller, ControllerBinding):
        binding = controller
        if binding.checkpoint_sha256 != checkpoint_sha256:
            raise ValueError("controller binding belongs to a different checkpoint")
        identity, version, ledger, boundary = _controller_snapshot(binding.controller)
        if (identity != binding.controller_identity or version != binding.controller_version):
            raise ValueError("controller state changed after checkpoint binding")
        header, context, blocks, state_blob = _decode(compressed, load_context=False)
        expected = _validate_controller_metadata(header)
        actual = {
            "identity": binding.controller_identity,
            "version": binding.controller_version,
            "ledger_sha256": binding.ledger_sha256,
            "boundary_sha256": binding.boundary_sha256,
        }
        if actual["identity"] != expected["identity"] or actual["version"] != expected["version"]:
            raise ValueError("controller binding does not match checkpoint")
    elif controller is not None:
        binding = bind_controller(compressed, controller, metadata=metadata)
        header, context, blocks, state_blob = _decode(compressed, load_context=False)
    else:
        raise ValueError("refusing restore without allocator/JNI controller binding")
    _verify_regions(header, blocks)
    controller_state = _load_controller_state(header, state_blob)
    if controller_state is not None and not restore_controller_state:
        raise ValueError("explicit controller state restore is required")
    if controller_state is None and restore_controller_state:
        raise ValueError("checkpoint has no controller state to restore")
    # Parse the CPU context and validate all target mappings before importing
    # controller state.  A malformed context or incompatible target mapping
    # must not leave the live controller mutated by a later importer call.
    context = _load_context(context)
    _preflight_mappings(cpu, header["regions"])
    mapped_regions = 0
    rollback_context, rollback_snapshots, _ = _capture_rollback_plan(cpu, header["regions"])

    def assert_binding_current() -> None:
        identity, version, ledger, boundary = _controller_snapshot(binding.controller)
        if (identity != binding.controller_identity
                or version != binding.controller_version
                or _canonical_digest(ledger) != binding.ledger_sha256
                or _canonical_digest(boundary) != binding.boundary_sha256):
            raise ValueError("controller state changed after checkpoint binding")

    # Reading the rollback snapshot is part of the restore transaction.  A
    # controller mutation during that read must be rejected before import.
    assert_binding_current()
    rollback_controller = None
    if controller_state is not None:
        schema, exporter, importer = _controller_state_interface(binding.controller)
        if schema != header["controller_state_schema"]:
            raise ValueError("controller state schema differs from checkpoint")
        previous_state = _canonical_mapping(exporter(), "state", limit=MAX_CONTROLLER_STATE)
        assert_binding_current()

        def rollback_controller() -> None:
            try:
                importer(previous_state)
                rollback_identity, rollback_version, rollback_ledger, rollback_boundary = _controller_snapshot(
                    binding.controller)
            except Exception as exc:
                raise ValueError("controller state rollback failed") from exc
            if (rollback_identity != binding.controller_identity
                    or rollback_version != binding.controller_version
                    or _canonical_digest(rollback_ledger) != binding.ledger_sha256
                    or _canonical_digest(rollback_boundary) != binding.boundary_sha256):
                raise ValueError("controller state rollback did not restore binding")

        try:
            importer(controller_state)
            identity, version, ledger, boundary = _controller_snapshot(binding.controller)
            if (identity != binding.controller_identity or version != binding.controller_version
                    or _canonical_digest(ledger) != binding.ledger_sha256
                    or _canonical_digest(boundary) != binding.boundary_sha256):
                raise ValueError("controller state import changed checkpoint boundary")
        except Exception as exc:
            try:
                rollback_controller()
            except Exception as rollback_exc:
                raise ValueError("controller state import failed and rollback failed") from rollback_exc
            if isinstance(exc, ValueError):
                raise
            raise ValueError("controller state import failed") from exc
    else:
        identity, version, ledger, boundary = _controller_snapshot(binding.controller)
        if (identity != binding.controller_identity or version != binding.controller_version
                or _canonical_digest(ledger) != binding.ledger_sha256
                or _canonical_digest(boundary) != binding.boundary_sha256):
            raise ValueError("controller state changed after checkpoint binding")
    try:
        newly_mapped = []
        existing = list(cpu.mem_regions())
        for row, block in zip(header["regions"], blocks, strict=True):
            overlaps = [(start, end, perms) for start, end, perms in existing
                        if start <= row["end"] and row["start"] <= end]
            covers = [(start, end, perms) for start, end, perms in overlaps
                      if start <= row["start"] and row["end"] <= end]
            if overlaps and not covers:
                raise ValueError("checkpoint region partially overlaps an existing mapping")
            if covers and any(perms != row["perms"] for _, _, perms in covers):
                raise ValueError("checkpoint region permissions differ from existing mapping")
            if not covers:
                cpu.mem_map(row["start"], row["size"], row["perms"])
                existing.append((row["start"], row["end"], row["perms"]))
                newly_mapped.append(row)
                mapped_regions += 1
            address = row["start"]
            for chunk in _decompressed_chunks(block, int(row["size"])):
                if chunk:
                    cpu.mem_write(address, chunk)
                    address += len(chunk)
        cpu.context_restore(context)
        # Treat controller stability through the final CPU write/context step
        # as part of the same transaction before exposing success.
        assert_binding_current()
    except Exception as exc:
        rollback_error = None
        try:
            _rollback_cpu(cpu, rollback_context, rollback_snapshots)
        except Exception as rollback_exc:
            rollback_error = rollback_exc
        unmap_error = None
        for row in reversed(newly_mapped):
            try:
                cpu.mem_unmap(row["start"], row["size"])
            except Exception as unmap_exc:
                if unmap_error is None:
                    unmap_error = unmap_exc
        if rollback_error is not None or unmap_error is not None:
            if rollback_controller is not None:
                try:
                    rollback_controller()
                except Exception as rollback_controller_exc:
                    raise ValueError("CPU and controller rollback failed") from rollback_controller_exc
            if rollback_error is not None and unmap_error is not None:
                raise ValueError("CPU restore rollback and mapping cleanup failed") from unmap_error
            if rollback_error is not None:
                raise rollback_error from exc
            raise ValueError("CPU restore mapping cleanup failed") from unmap_error
        if rollback_controller is not None:
            try:
                rollback_controller()
            except Exception as rollback_exc:
                raise ValueError("CPU restore failed and controller rollback failed") from rollback_exc
        raise
    return {"region_count": len(header["regions"]), "mapped_regions": mapped_regions, "restored": True,
            "execution_after_restore": False, "controller_bound": True,
            "controller_validated": True,
            "controller_state_present": controller_state is not None,
            "controller_state_restored": controller_state is not None,
            "resumable": controller_state is not None,
            "controller_identity": binding.controller_identity,
            "controller_version": binding.controller_version}


def verify_checkpoint(compressed: bytes, metadata: dict) -> dict:
    """Preflight a checkpoint without binding or executing a controller."""
    actual = hashlib.sha256(compressed).hexdigest()
    if metadata.get("compressed_sha256") and actual != metadata["compressed_sha256"]:
        raise ValueError("checkpoint compressed digest differs")
    header, _, blocks, state_blob = _decode(compressed, load_context=False)
    if (header.get("format") != metadata.get("format")
            or header.get("regions") != metadata.get("regions")
            or header.get("ledger_summary") != metadata.get("ledger_summary")
            or header.get("boundary") != metadata.get("boundary")
            or header.get("controller") != metadata.get("controller")):
        raise ValueError("checkpoint metadata differs")
    for key in ("controller_state_serialized", "controller_state_restored", "resumable",
                "controller_state_schema", "controller_state_sha256",
                "controller_state_size", "controller_state_compressed_size"):
        if key in metadata and header.get(key, False) != metadata[key]:
            raise ValueError("checkpoint controller state metadata differs")
    _validate_controller_metadata(header)
    _verify_regions(header, blocks)
    _load_controller_state(header, state_blob)
    return {"valid": True, "compressed_sha256": actual, "region_count": len(blocks),
            "controller_required": True, "controller_validated": False,
            "controller_state_present": _controller_state_present(header),
            "controller_state_restored": False,
            "resumable": _controller_state_present(header),
            "execution_performed": False}


def write_checkpoint(path: Path, compressed: bytes, metadata: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(compressed)
    path.with_suffix(path.suffix + ".json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
