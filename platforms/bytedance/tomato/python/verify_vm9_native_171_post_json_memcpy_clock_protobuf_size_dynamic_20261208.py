"""Validate the redacted callback-9..13 continuation summary."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
EVIDENCE = ROOT / "evidence" / "vm9_native_171_post_json_memcpy_clock_protobuf_size_dynamic_20261208.json"
SCHEMA = "vm9-native-171-post-json-memcpy-clock-protobuf-size-dynamic-20261208-v3"


def validate(data: dict) -> None:
    assert data["schema"] == SCHEMA
    assert data["evidence_label"] == "Sample verified"
    assert all(data["parent_chain"][key] is True for key in ("json_numeric_parent_verified", "ten_node_json_append_verified", "cstring_constructor_verified"))
    callbacks = data["callbacks"]
    assert [row["index"] for row in callbacks] == [9, 10, 11, 12, 13]
    for row in callbacks:
        assert row["returned"] is True and row["caller_state_restored"] is True
        assert row["allocator_event_delta"] == 0 and row["retained_json_and_mutex_preserved"] is True
    assert [callbacks[i]["copy_length"] for i in (0, 1, 3)] == [64, 296, 16]
    assert callbacks[2]["instruction_observations"] == 3058
    thirteenth = callbacks[4]
    assert (thirteenth["instruction_observations"], thirteenth["native_write_observations"]) == (7987, 384)
    assert (thirteenth["native_size_helper_entries"], thirteenth["inherited_strlen_service_calls"]) == (5, 22)
    assert (thirteenth["message_nodes_observed"], thirteenth["field_descriptors_observed"], thirteenth["input_spans_observed"]) == (5, 104, 47)
    assert thirteenth["independent_wire_size_matches_native_return_and_packed_result"] is True
    assert thirteenth["descriptor_changed_only_at_exact_eight_byte_result"] is True
    assert thirteenth["result_write_observations"] == [{"PC": "main:0x2889d4", "descriptor_offset": 16, "width": 8}]
    assert data["next_boundary"] == {
        "callsite_offset": "0x16aa48", "cursor_offset": "0x10b1f4", "descriptor_prefix_width": 24,
        "wrapper_offset": "0x2889e0", "target_offset": "0x248dd8", "callback_executed": False,
        "unknown_callback_policy": "stop before VM call", "wrapper_and_target_in_executable_library_segments": True,
        "wrapper_code_matches_original_library": True, "target_code_matches_original_library": True,
        "arg1_mapped": True, "arg2_mapped": False, "arguments_tracked_or_retained_state": False,
    }
    providers = data["providers"]
    assert providers["new_providers"] == providers["new_svc_events"] == providers["new_jni_effects"] == []
    assert providers["real_art_jvm_execution"] is providers["android_execution"] is False
    assert providers["complete_standalone_signer_verified"] is providers["online_acceptance_verified"] is False
    for digest in data["private_capture_sha256"].values():
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


def main() -> None:
    validate(json.loads(EVIDENCE.read_text(encoding="utf-8")))
    print(json.dumps({"schema": SCHEMA, "callbacks": 5, "next_callback_executed": False,
                      "complete_standalone_signer_verified": False, "online_acceptance_verified": False}))


if __name__ == "__main__":
    main()
