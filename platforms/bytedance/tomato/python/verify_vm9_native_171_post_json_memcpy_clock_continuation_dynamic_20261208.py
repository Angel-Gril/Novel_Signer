"""Validate the redacted callback-9..11 continuation summary."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
EVIDENCE = ROOT / "evidence" / "vm9_native_171_post_json_memcpy_clock_continuation_dynamic_20261208.json"
SCHEMA = "vm9-native-171-post-json-memcpy-clock-continuation-dynamic-20261208-v1"


def validate(data: dict) -> None:
    assert data["schema"] == SCHEMA
    assert data["evidence_label"] == "Sample verified"
    parent = data["parent_chain"]
    assert all(parent[key] is True for key in ("json_numeric_parent_verified", "ten_node_json_append_verified", "cstring_constructor_verified"))
    assert all(parent[key] is False for key in ("source_values_or_hashes_exported", "allocation_contents_exported", "native_snapshot_used_as_model_input"))
    callbacks = data["callbacks"]
    assert [row["index"] for row in callbacks] == [9, 10, 11]
    for row in callbacks:
        assert row["returned"] is True
        assert row["caller_state_restored"] is True
        assert row["allocator_event_delta"] == 0
        assert row["matching_libc_memcpy_body_executed"] is False if row["index"] < 11 else True
    ninth, tenth, eleventh = callbacks
    assert (ninth["copy_length"], ninth["instruction_observations"], ninth["native_write_observations"]) == (64, 2063, 150)
    assert ninth["copy_equal_at_return"] and ninth["destination_reused_retired_stack_storage"]
    assert (tenth["copy_length"], tenth["instruction_observations"], tenth["native_write_observations"]) == (296, 4723, 321)
    assert tenth["copy_equal_at_return"] and tenth["destination_is_previous_destroyed_constructor_object"]
    assert (eleventh["instruction_observations"], eleventh["native_write_observations"]) == (3058, 211)
    assert eleventh["clock_provider_calls"] == 1 and eleventh["clock_id_realtime"]
    assert eleventh["descriptor_result_write_width"] == 8 and eleventh["descriptor_changed_only_at_result"]
    boundary = data["next_boundary"]
    assert boundary == {
        "callsite_offset": "0x16aa48",
        "wrapper_offset": "0x2884d8",
        "target_offset": "0x347f60",
        "callback_executed": False,
        "unknown_callback_policy": "stop before VM call",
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
    print(json.dumps({"schema": SCHEMA, "callbacks": 3, "next_callback_executed": False,
                      "complete_standalone_signer_verified": False,
                      "online_acceptance_verified": False}))


if __name__ == "__main__":
    main()
