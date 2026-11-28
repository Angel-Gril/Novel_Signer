import unittest
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_recorded_callback_boundary import ENTRY_FLAGS, check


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
    def test_shared_history_requires_return_evidence(self):
        before, after = report(1), report(2)
        for doc in (before, after):
            del doc["post_constructor_window"]["executed_VM_callbacks"][0]["wrapper_returned_to_VM"]
        with self.assertRaisesRegex(ValueError, "callback 1.*return"):
            check(before, after, 2)

    def test_shared_history_requires_confirmed_entry_flags(self):
        for key in ENTRY_FLAGS:
            for value in (False, None, 1, "true", "missing"):
                with self.subTest(key=key, value=value):
                    before, after = report(1), report(2)
                    for doc in (before, after):
                        record = doc["post_constructor_window"]["executed_VM_callbacks"][0]
                        if value == "missing":
                            del record[key]
                        else:
                            record[key] = value
                    with self.assertRaisesRegex(ValueError, "callback 1.*" + key):
                        check(before, after, 2)

    def test_shared_history_supports_confirmed_return_formats(self):
        for keys in (("returned",), ("wrapper_returned_to_VM",), ("returned", "wrapper_returned_to_VM")):
            with self.subTest(keys=keys):
                before, after = report(1), report(2)
                for doc in (before, after):
                    record = doc["post_constructor_window"]["executed_VM_callbacks"][0]
                    del record["wrapper_returned_to_VM"]
                    record.update({key: True for key in keys})
                check(before, after, 2)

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


class CommandLineTests(unittest.TestCase):
    def run_check(self, before, after):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / "previous.json"
            candidate = root / "candidate.json"
            previous.write_text(json.dumps(before), encoding="utf-8")
            candidate.write_text(json.dumps(after), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(Path(__file__).with_name("check_recorded_callback_boundary.py")),
                 str(previous), str(candidate), "--returned", "2"],
                capture_output=True, text=True, timeout=15, check=False,
            )

    def test_valid_reports_print_consistent_result(self):
        result = self.run_check(report(1), report(2))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "report_consistent=true returned=2 next_unentered=3")
        self.assertEqual(result.stderr, "")

    def test_missing_return_evidence_fails_without_success_output(self):
        before, after = report(1), report(2)
        for doc in (before, after):
            del doc["post_constructor_window"]["executed_VM_callbacks"][0]["wrapper_returned_to_VM"]
        result = self.run_check(before, after)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertRegex(result.stderr, r"^UNVERIFIED: callback 1.*return")

    def test_contradictory_entry_fails_without_success_output(self):
        before, after = report(1), report(2)
        for doc in (before, after):
            doc["post_constructor_window"]["executed_VM_callbacks"][0]["target_entered"] = False
        result = self.run_check(before, after)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertRegex(result.stderr, r"^UNVERIFIED: callback 1.*target_entered")


if __name__ == "__main__":
    unittest.main()
