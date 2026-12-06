"""Verify the suffix continuation statically up to the target SVC boundary.

This verifier binds raw ARM64 words and decoded instructions from the supplied
ELF. It does not execute either SVC, emulate the post-SVC helpers, or claim a
native suffix return. The inherited digest record is retained only as a
source-bound provenance reference; its historical runtime graph is not replayed
here.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile


SCHEMA = "vm9-native-171-suffix-continuation-static-20261206-v1"
STOP = 0x286E10
TARGET_SVC = 0x286EC8
RETURN = 0x287160
NEXT_FUNCTION = 0x287168
REPO_ROOT = Path(__file__).resolve().parents[4]
OWNER = REPO_ROOT / "platforms/bytedance/tomato/python/vm9_request_transform.py"
DIGEST_EVIDENCE = REPO_ROOT / "platforms/bytedance/tomato/evidence/vm9_native_171_suffix_digest_20261120.json"

RANGES = {
    "pre_svc_selector_bridge": (0x286E10, 0x286ED0),
    "svc_return_trampoline": (0x286ED0, 0x286F10),
    "sized_version_transform_return": (0x286F10, 0x287164),
    "next_metadata_function_entry": (0x287168, 0x28716C),
}

UNDECODED_WORDS = {
    0x286ECC: "de017047",
    0x287070: "ebff1fd6",
}

ANCHORS = {
    0x286E10: ("090882d2", "mov", "x9, #0x1040"),
    0x286E84: ("ff0301d1", "sub", "sp, sp, #0x40"),
    0x286E98: ("03000094", "bl", "#0x286ea4"),
    0x286EC8: ("010000d4", "svc", "#0"),
    0x286F10: ("b88c0294", "bl", "#0x32a1f0"),
    0x286F34: ("f0aefb97", "bl", "#0x172af4"),
    0x286F50: ("e00317aa", "mov", "x0, x23"),
    0x287024: ("e8070090", "adrp", "x8, #0x383000"),
    0x287074: ("010000d4", "svc", "#0"),
    0x287160: ("c0035fd6", "ret", ""),
    0x287168: ("fd7bbaa9", "stp", "x29, x30, [sp, #-0x60]!"),
}

CLAIMS = {
    "selector_bridge_static_bound": True,
    "target_suffix_svc_static_bound": True,
    "sized_string_static_bound": True,
    "version_read_static_bound": True,
    "transform_output_and_cleanup_static_bound": True,
    "next_metadata_function_static_bound": True,
    "target_svc_executed": False,
    "alternate_svc_0x287074_executed": False,
    "native_sized_string_runtime_verified": False,
    "native_version_read_verified": False,
    "current_native_suffix_return_verified": False,
    "ordinary_Cronet_six_headers_verified": False,
    "complete_standalone_signer_verified": False,
    "native_memory_used_as_python_model_input": False,
    "stale_inherited_provenance": True,
}

OWNER_MAP = [
    {"native_range": "0x286f10-0x286f30", "owner_operation": "allocate(24), construct_filled_string_object(length=16), construct_scoped_string_reference"},
    {"native_range": "0x286f34-0x286f4c", "owner_operation": "get_request_version_word; store version_scratch; convert timestamp to big-endian time_scratch"},
    {"native_range": "0x286f50-0x287020", "owner_operation": "construct empty combined; three 4-byte substring/append/destroy groups; append version and time sized strings"},
    {"native_range": "0x287024-0x2870b0", "owner_operation": "dynamic transform dispatch precursor; alternate SVC trampoline; seed read; indirect dispatch"},
    {"native_range": "0x2870b0-0x287160", "owner_operation": "hex/output formatting, release/destroy sequence, TLS canary check and return"},
    {"native_range": "0x287168", "owner_operation": "next function entry: construct_request_metadata"},
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _reader(path: Path):
    stream = path.open("rb")
    elf = ELFFile(stream)
    segments = [segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]

    def read(address: int, size: int) -> bytes:
        for segment in segments:
            start = int(segment["p_vaddr"])
            end = start + int(segment["p_filesz"])
            if start <= address and address + size <= end:
                stream.seek(int(segment["p_offset"]) + address - start)
                return stream.read(size)
        raise ValueError(f"ELF range unavailable at {address:#x}+{size:#x}")

    return stream, read


def _bind_words(read, start: int, end: int) -> list[dict]:
    if end <= start or (end - start) % 4:
        raise ValueError("static range must be a positive multiple of four")
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    rows = []
    for address in range(start, end, 4):
        raw = read(address, 4)
        decoded = list(decoder.disasm(raw, address))
        if len(decoded) == 1 and decoded[0].address == address and len(decoded[0].bytes) == 4:
            instruction = decoded[0]
            rows.append({"offset": hex(address), "bytes": raw.hex(),
                         "decoded": True, "mnemonic": instruction.mnemonic,
                         "operands": instruction.op_str})
        else:
            rows.append({"offset": hex(address), "bytes": raw.hex(),
                         "decoded": False, "mnemonic": None, "operands": None})
    return rows


def _all_rows(data: dict) -> list[dict]:
    result = []
    for name in RANGES:
        result.extend(data["static_instruction_bindings"][name])
    return result


def _expected_rows(read) -> dict[str, list[dict]]:
    return {name: _bind_words(read, start, end) for name, (start, end) in RANGES.items()}


def _validate_rows(rows: list[dict], start: int, end: int) -> None:
    assert len(rows) == (end - start) // 4
    assert [int(row["offset"], 16) for row in rows] == list(range(start, end, 4))
    for row in rows:
        assert isinstance(row["bytes"], str) and len(row["bytes"]) == 8
        assert isinstance(row["decoded"], bool)
        if row["decoded"]:
            assert isinstance(row["mnemonic"], str) and isinstance(row["operands"], str)
        else:
            assert row["mnemonic"] is None and row["operands"] is None


def build(elf: Path, libc: Path) -> dict:
    if not elf.is_file() or not libc.is_file():
        raise FileNotFoundError("--elf and --libc must be regular files")
    if not OWNER.is_file() or not DIGEST_EVIDENCE.is_file():
        raise FileNotFoundError("owner or inherited digest evidence is missing")
    inherited = json.loads(DIGEST_EVIDENCE.read_text(encoding="utf-8"))
    if inherited.get("schema") != "vm9-native-171-suffix-digest-20261120-v1":
        raise ValueError("unexpected inherited digest evidence schema")
    stream, read = _reader(elf)
    try:
        rows = _expected_rows(read)
        for address, (_, mnemonic, operands) in ANCHORS.items():
            row = next(row for group in rows.values() for row in group
                       if int(row["offset"], 16) == address)
            assert row["decoded"] and (row["mnemonic"], row["operands"]) == (mnemonic, operands)
            assert row["bytes"] == ANCHORS[address][0]
        for address, raw in UNDECODED_WORDS.items():
            row = next(row for group in rows.values() for row in group
                       if int(row["offset"], 16) == address)
            assert row["decoded"] is False and row["bytes"] == raw
    finally:
        stream.close()
    return {
        "schema": SCHEMA,
        "evidence_label": "Static only",
        "input_provenance": {"Metasec_sha256": sha256(elf), "Bionic_sha256": sha256(libc)},
        "source_fingerprints": {
            "owner_sha256": sha256(OWNER),
            "inherited_digest_evidence_sha256": sha256(DIGEST_EVIDENCE),
        },
        "inherited_boundary": {
            "digest_stop": hex(STOP),
            "digest_schema": inherited["schema"],
            "digest_evidence_is_stale_source_bound": True,
        },
        "pre_svc_boundary": {
            "pc_offset": hex(TARGET_SVC), "instruction": "010000d4",
            "svc_number": "runtime X8 (SVC immediate is #0)",
            "target_svc_executed": False, "entered_svc_handler": False,
            "handler_reads": 0, "main_svc_delta": 0,
        },
        "static_instruction_bindings": rows,
        "owner_operation_map": OWNER_MAP,
        "claims": dict(CLAIMS),
        "limitations": [
            "The fifth main-image SVC has no verified provider in the current replay policy.",
            "The alternate SVC word at +0x287074 is statically present but was not executed.",
            "Static bindings do not establish runtime register, memory, allocator, or syscall effects.",
            "The inherited post-digest frozen evidence is source-bound and is not replayed here.",
        ],
    }


def validate(data: dict) -> None:
    assert data["schema"] == SCHEMA
    assert data["evidence_label"] == "Static only"
    assert data["claims"] == CLAIMS
    assert data["inherited_boundary"] == {
        "digest_stop": hex(STOP),
        "digest_schema": "vm9-native-171-suffix-digest-20261120-v1",
        "digest_evidence_is_stale_source_bound": True,
    }
    assert data["pre_svc_boundary"] == {
        "pc_offset": hex(TARGET_SVC), "instruction": "010000d4",
        "svc_number": "runtime X8 (SVC immediate is #0)",
        "target_svc_executed": False, "entered_svc_handler": False,
        "handler_reads": 0, "main_svc_delta": 0,
    }
    assert data["owner_operation_map"] == OWNER_MAP
    bindings = data["static_instruction_bindings"]
    assert set(bindings) == set(RANGES)
    for name, (start, end) in RANGES.items():
        _validate_rows(bindings[name], start, end)
    for address, (raw, mnemonic, operands) in ANCHORS.items():
        row = next(row for row in _all_rows(data) if int(row["offset"], 16) == address)
        assert row["decoded"] and row["bytes"] == raw
        assert (row["mnemonic"], row["operands"]) == (mnemonic, operands)
    for address, raw in UNDECODED_WORDS.items():
        row = next(row for row in _all_rows(data) if int(row["offset"], 16) == address)
        assert row["decoded"] is False and row["bytes"] == raw
    assert data["source_fingerprints"]["owner_sha256"] == sha256(OWNER)
    assert len(data["source_fingerprints"]["inherited_digest_evidence_sha256"]) == 64
    assert all(len(data["input_provenance"][key]) == 64
               for key in ("Metasec_sha256", "Bionic_sha256"))
    undecoded = [row for row in _all_rows(data) if not row["decoded"]]
    assert {int(row["offset"], 16) for row in undecoded} == set(UNDECODED_WORDS)


def damaged_evidence_rejected(data: dict) -> int:
    changes = [
        (("claims", "target_svc_executed"), True),
        (("claims", "native_version_read_verified"), True),
        (("pre_svc_boundary", "instruction"), "00000000"),
        (("static_instruction_bindings", "pre_svc_selector_bridge", 0, "bytes"), "00000000"),
        (("static_instruction_bindings", "sized_version_transform_return", 0, "mnemonic"), "nop"),
        (("source_fingerprints", "owner_sha256"), "0" * 64),
        (("owner_operation_map", 0, "owner_operation"), "forged"),
    ]
    for path, value in changes:
        bad = deepcopy(data)
        target = bad
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = value
        try:
            validate(bad)
        except (AssertionError, KeyError, TypeError, ValueError):
            continue
        raise AssertionError(f"damaged static suffix evidence accepted: {path}")
    return len(changes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--libc", type=Path)
    parser.add_argument("--output", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--capture", action="store_true")
    modes.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    if args.capture and (args.elf is None or args.libc is None or args.output is None):
        parser.error("--capture requires --elf, --libc and --output")
    if args.replay and (args.elf is None or args.libc is None):
        parser.error("--replay requires --elf and --libc")
    evidence = args.output if args.capture else Path(__file__).resolve().parents[1] / "evidence" / "vm9_native_171_suffix_continuation_static_20261206.json"
    if args.capture:
        if evidence.exists():
            raise FileExistsError("refusing to overwrite static evidence")
        data = build(args.elf, args.libc)
        validate(data)
        rejected = damaged_evidence_rejected(data)
        evidence.parent.mkdir(parents=True, exist_ok=True)
        evidence.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    else:
        data = json.loads(evidence.read_text(encoding="utf-8"))
        validate(data)
        rejected = damaged_evidence_rejected(data)
        if args.replay:
            assert build(args.elf, args.libc) == data, "fresh static ELF binding differs"
    print(json.dumps({
        "schema": SCHEMA,
        "static_instruction_words": sum(len(rows) for rows in data["static_instruction_bindings"].values()),
        "undecoded_words": sum(not row["decoded"] for row in _all_rows(data)),
        "damaged_evidence_rejected": rejected,
        "target_svc_executed": False,
        "current_native_suffix_return_verified": False,
    }))


if __name__ == "__main__":
    main()
