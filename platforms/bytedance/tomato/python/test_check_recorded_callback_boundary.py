import unittest
from copy import deepcopy

from check_recorded_callback_boundary import check


def report(count):
    def entry(index, entered):
        return {
            "callsite_offset": "call",
            "cursor_offset": str(index),
            "wrapper_offset": "wrapper",
            "target_offset": "target",
            "VM_callback_executed": entered,
            "wrapper_entered": entered,
            "target_entered": entered,
        }

    ledger = [dict(entry(i, True), wrapper_returned_to_VM=True) for i in range(count)]
    return {"post_constructor_window": {
        "executed_VM_callbacks": ledger,
        "next_VM_callback_before_execution": entry(count, False),
        "stop_reason": "next_VM_callback_before_execution",
        "stop_PC": "main:call",
        "callback_returned": bool(count),
    }}


class ReturnEvidenceTests(unittest.TestCase):
    def test_summary_must_match_ledger(self):
        for count, side in [(0, 0), (0, 1), (1, 0), (1, 1)]:
            for flag in [not bool(count + side), None, int(bool(count + side))]:
                with self.subTest(count=count, side=side, flag=flag):
                    pair = [report(count), report(count + 1)]
                    pair[side]["post_constructor_window"]["callback_returned"] = flag
                    with self.assertRaisesRegex(ValueError, "callback_returned"):
                        check(*pair, count + 1)

    def test_conflicting_return_flags_in_shared_history(self):
        before, after = report(1), report(2)
        record = before["post_constructor_window"]["executed_VM_callbacks"][0]
        record["returned"] = False
        after["post_constructor_window"]["executed_VM_callbacks"][0] = deepcopy(record)
        with self.assertRaisesRegex(ValueError, "callback 1.*returned"):
            check(before, after, 2)

    def test_legacy_history_and_optional_summary(self):
        before, after = report(1), report(2)
        for doc in (before, after):
            window = doc["post_constructor_window"]
            del window["callback_returned"]
            first = window["executed_VM_callbacks"][0]
            first["returned"] = first.pop("wrapper_returned_to_VM")
        check(before, after, 2)

    def test_initial_transition(self):
        check(report(0), report(1), 1)


if __name__ == "__main__":
    unittest.main()
