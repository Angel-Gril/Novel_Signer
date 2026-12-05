import copy

from verify_callback53_admission import validate


def main() -> None:
    report = {"boundary": {
        "cursor_offset": "0x10bad8",
        "wrapper_offset": "0x2885d0",
        "target_offset": "0x248344",
        "VM_callback_executed": False,
        "wrapper_entered": False,
        "target_entered": False,
    }}
    assert validate(report)["admission_verified"]
    for damage in (
        {"boundary": {**report["boundary"], "target_offset": "0x0"}},
        {"boundary": {**report["boundary"], "target_entered": True}},
        {**report, "return": {"returned": True}},
        {**report, "historical_return": {"returned": True}},
    ):
        try:
            validate(damage)
        except ValueError:
            continue
        raise AssertionError("damaged callback-53 admission accepted")
    print("callback53_admission_guard=true current_return_claim_rejected=true")


if __name__ == "__main__":
    main()
