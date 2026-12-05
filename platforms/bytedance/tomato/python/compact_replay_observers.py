"""Conservatively release completed native replay observer buffers.

The continuation classes retain one observer object per callback. This helper
only clears fields whose names identify transient observation buffers and only
when the caller explicitly supplies the completed callback ordinals. Protected
state, allocator ledgers, entry records, shadows and pending writes remain.
"""
from __future__ import annotations

import re
from typing import Iterable


_TRANSIENT = (
    "trace", "dispatch", "writes", "code", "rows", "records",
    "payload_bytes", "start_alloc_bytes", "instruction_rows", "write_rows",
)
_RETAIN = ("state", "events", "live", "entry", "parent", "shadow", "protected", "pending")


def _ordinal(field: str) -> int | None:
    digits = re.findall(r"(?<![a-z])([1-9][0-9]*)", field.casefold())
    return int(digits[-1]) if digits else None


def _is_transient(field: str) -> bool:
    name = field.casefold().lstrip("_")
    if any(token in name for token in _RETAIN):
        return False
    return any(token in name for token in _TRANSIENT)


def compact_completed_observers(obj: object, completed: Iterable[int], *, keep: Iterable[int] = ()) -> list[str]:
    """Clear transient buffers for explicitly completed callback ordinals.

    Returns field names cleared. The function never follows or mutates nested
    objects and refuses fields without an unambiguous numeric ordinal.
    """
    completed_set = set(completed) - set(keep)
    cleared: list[str] = []
    for field, value in list(vars(obj).items()):
        ordinal = _ordinal(field)
        if ordinal is None or ordinal not in completed_set or not _is_transient(field):
            continue
        if isinstance(value, list):
            setattr(obj, field, [])
            cleared.append(field)
        elif isinstance(value, dict):
            setattr(obj, field, {})
            cleared.append(field)
        elif isinstance(value, (bytes, bytearray)):
            setattr(obj, field, b"")
            cleared.append(field)
    return cleared
