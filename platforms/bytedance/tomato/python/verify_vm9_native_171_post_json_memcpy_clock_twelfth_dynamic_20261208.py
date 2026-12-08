"""Validate the redacted callback-9..12 continuation summary."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
EVIDENCE = ROOT / "evidence" / "vm9_native_171_post_json_memcpy_clock_twelfth_dynamic_20261208.json"
SCHEMA = "vm9-native-171-post-json-memcpy-clock-continuation-dynamic-20261208-v2"


def validate(data: dict) -> None:
    assert data["schema"] == SCHEMA
    assert data["evidence_label"] == "Sample verified"
    parent = data["parent_chain"]
    assert all(parent[key] is True for key in ("json_numeric_parent_verified", "ten_node_json_append_verified", "cstring_constructor_verified"))
    assert all(parent[key] is False for key in ("source_values_or_hashes_exported", "allocation_contents_exported", "native_snapshot_used_as_model_input"))
    callbacks = data["callbacks"]
    assert [row["index"] for row in callbacks] == [9, 10, 11, 12]
    for row in callbacks:
        assert row["returned"] is True
        assert row["caller_state_restored"] is True
        assert row["allocator_event_delta"] == 0
        assert row["retained_json_and_mutex_preserved"] is True
    assert callbacks[0]["copy_length"] == 64
    assert callbacks[1]["copy_length"] == 296
    assert callbacks[2]["instruction_observations"] == 3058
    assert callbacks[3]["copy_length"] == 16
    assert callbacks[3]["instruction_observations"] == 983
    assert callbacks[3]["native_write_observations"] == 73
    assert callbacks[3]["copy_equal_at_return"] is True
    assert all(row["matching_libc_memcpy_body_executed"] is False for row in (callbacks[0], callbacks[1], callbacks[3]))
    assert data["next_boundary"] == {
        "callsite_offset": "0x16aa48",
        "cursor_offset": "0x10b1c8",
        "wrapper_offset": "0x2889c4",
        "target_offset": "0x2a3378",
        "descriptor_prefix_width": 24,
        "callback_executed": False,
        "unknown_callback_policy": "stop before VM call",
        "wrapper_and_target_in_executable_library_segments": True,
        "wrapper_code_matches_original_library": True,
        "target_code_matches_original_library": True,
        "arguments_mapped": True,
        "arguments_tracked_or_retained_state": False,
    }
    providers = data["providers"]
    assert providers["new_providers"] == providers["new_svc_events"] == providers["new_jni_effects"] == []
    assert providers["real_art_jvm_execution"] is providers["android_execution"] is False
    assert providers["complete_standalone_signer_verified"] is providers["online_acceptance_verified"] is False
    for digest in data["private_capture_sha256"].values():
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


def main() -> None:
    data = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    validate(data)
    print(json.dumps({"schema": SCHEMA, "callbacks": 4, "next_callback_executed": False,
                      "complete_standalone_signer_verified": False,
                      "online_acceptance_verified": False}))


if __name__ == "__main__":
    main()
