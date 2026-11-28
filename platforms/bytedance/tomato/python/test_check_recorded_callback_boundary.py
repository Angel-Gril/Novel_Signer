import unittest
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_recorded_callback_boundary import ARGUMENT_FLAGS, ENTRY_FLAGS, check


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

    def test_unentered_callback_return_flags(self):
        for side in (0, 1):
            for key in ("returned", "wrapper_returned_to_VM"):
                before, after = report(1), report(2)
                pending = (before, after)[side]["post_constructor_window"]["next_VM_callback_before_execution"]
                pending.update(returned=False, wrapper_returned_to_VM=False)
                check(before, after, 2)
                for value in (True, 0, 1, None, "false"):
                    with self.subTest(side=side, key=key, value=value):
                        pending[key] = value
                        with self.assertRaisesRegex(ValueError, "unentered callback.*" + key):
                            check(before, after, 2)

    def test_completed_callback_preserves_recorded_argument_flags(self):
        for key in ARGUMENT_FLAGS:
            for expected in (False, True):
                before, after = report(1), report(2)
                pending = before["post_constructor_window"]["next_VM_callback_before_execution"]
                completed = after["post_constructor_window"]["executed_VM_callbacks"][-1]
                pending[key] = expected
                completed[key] = expected
                check(before, after, 2)
                for value in (not expected, int(expected), None, "missing"):
                    with self.subTest(key=key, expected=expected, value=value):
                        if value == "missing":
                            del completed[key]
                        else:
                            completed[key] = value
                        with self.assertRaisesRegex(ValueError, key):
                            check(before, after, 2)

    def test_argument_flag_cannot_be_malformed_in_both_reports(self):
        before, after = report(1), report(2)
        before["post_constructor_window"]["next_VM_callback_before_execution"]["arg1_is_mapped"] = None
        after["post_constructor_window"]["executed_VM_callbacks"][-1]["arg1_is_mapped"] = None
        with self.assertRaisesRegex(ValueError, "arg1_is_mapped"):
            check(before, after, 2)

    def test_older_pending_record_can_omit_a_newer_argument_observation(self):
        before, after = report(1), report(2)
        after["post_constructor_window"]["executed_VM_callbacks"][-1]["arg1_is_mapped"] = True
        check(before, after, 2)

    def test_direct_comparison_preserves_numeric_type_and_zero_sign(self):
        for values in ((1, True), (1, 1.0), (-0.0, 0.0)):
            with self.subTest(values=values):
                documents = [report(1), report(2)]
                for doc, value in zip(documents, values):
                    doc["post_constructor_window"]["executed_VM_callbacks"][0]["measurement"] = value
                with self.assertRaisesRegex(ValueError, "earlier callback records changed"):
                    check(*documents, 2)


class CommandLineTests(unittest.TestCase):
    def run_check(self, before, after):
        return self.run_raw_check(json.dumps(before), json.dumps(after))

    def run_raw_check(self, before, after):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / "previous.json"
            candidate = root / "candidate.json"
            previous.write_text(before, encoding="utf-8")
            candidate.write_text(after, encoding="utf-8")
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

    def assert_duplicate_rejected(self, transform):
        for side in (0, 1):
            with self.subTest(side="previous" if side == 0 else "candidate"):
                documents = [json.dumps(report(1)), json.dumps(report(2))]
                documents[side] = transform(documents[side])
                result = self.run_raw_check(*documents)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertRegex(result.stderr, r"^UNVERIFIED: .*duplicate JSON field")

    def test_duplicate_return_flag_is_rejected(self):
        self.assert_duplicate_rejected(lambda text: text.replace(
            '"wrapper_returned_to_VM": true',
            '"wrapper_returned_to_VM": false, "wrapper_returned_to_VM": true', 1))

    def test_duplicate_report_window_is_rejected(self):
        self.assert_duplicate_rejected(lambda text: '{"post_constructor_window": {}, ' + text[1:])

    def test_duplicate_identical_flags_are_rejected(self):
        self.assert_duplicate_rejected(lambda text: text.replace(
            '"callback_returned": true', '"callback_returned": true, "callback_returned": true', 1))

    def test_escaped_duplicate_field_is_rejected(self):
        self.assert_duplicate_rejected(lambda text: text.replace(
            '"target_entered": true', r'"target_entered": false, "target\u005fentered": true', 1))

    def test_nonstandard_numeric_constants_are_rejected(self):
        for number_text in ("NaN", "Infinity", "-Infinity"):
            for side in (0, 1):
                with self.subTest(number_text=number_text, side=side):
                    documents = [json.dumps(report(1)), json.dumps(report(2))]
                    documents[side] = '{"metadata": {"values": [' + number_text + ']}, ' + documents[side][1:]
                    result = self.run_raw_check(*documents)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertRegex(result.stderr, r"^UNVERIFIED: .*non-standard JSON number")

    def test_float_overflow_is_rejected(self):
        for number_text in ("1e10000", "-1e10000"):
            for side in (0, 1):
                with self.subTest(number_text=number_text, side=side):
                    documents = [json.dumps(report(1)), json.dumps(report(2))]
                    documents[side] = '{"measurement": ' + number_text + ', ' + documents[side][1:]
                    result = self.run_raw_check(*documents)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertRegex(result.stderr, r"^UNVERIFIED: .*finite float range")

    def test_distinct_overflowing_history_values_cannot_compare_equal(self):
        documents = [json.dumps(report(1)), json.dumps(report(2))]
        for side, number_text in enumerate(("1e10000", "2e10000")):
            documents[side] = documents[side].replace(
                '"cursor_offset": "0"', '"measurement": ' + number_text + ', "cursor_offset": "0"', 1)
        result = self.run_raw_check(*documents)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertRegex(result.stderr, r"^UNVERIFIED: .*finite float range")

    def test_excessive_nesting_fails_without_traceback(self):
        for side in (0, 1):
            with self.subTest(side=side):
                documents = [json.dumps(report(1)), json.dumps(report(2))]
                documents[side] = '{"nested": ' + '[' * 10000 + '0' + ']' * 10000 + ', ' + documents[side][1:]
                result = self.run_raw_check(*documents)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), "UNVERIFIED: report nesting exceeds supported depth")

    def test_finite_json_values_and_numeric_strings_are_accepted(self):
        before, after = report(1), report(2)
        values = [0, -17, 10 ** 100, 1.25, -2.5e20, 1.0e-200, None, True,
                  "NaN", "Infinity", "-Infinity", "1e10000"]
        for doc in (before, after):
            doc["metadata"] = {"values": values}
            doc["post_constructor_window"]["executed_VM_callbacks"][0]["values"] = values
        result = self.run_check(before, after)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "report_consistent=true returned=2 next_unentered=3")
        self.assertEqual(result.stderr, "")

    def run_measurement_check(self, previous_value, candidate_value):
        documents = [json.dumps(report(1)), json.dumps(report(2))]
        for index, value in enumerate((previous_value, candidate_value)):
            documents[index] = documents[index].replace(
                '"cursor_offset": "0"', '"measurement": ' + value + ', "cursor_offset": "0"', 1)
        return self.run_raw_check(*documents)

    def test_distinct_finite_decimals_cannot_compare_equal(self):
        pairs = (("1.00000000000000001", "1.00000000000000002"),
                 ("1." + "0" * 50 + "1", "1." + "0" * 50 + "2"),
                 ("9007199254740992.0", "9007199254740993.0"),
                 ("1e-10000", "2e-10000"), ("1e-10000", "0.0"),
                 ("-1e-10000", "-2e-10000"))
        for values in pairs:
            with self.subTest(values=values):
                result = self.run_measurement_check(*values)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), "UNVERIFIED: earlier callback records changed")

    def test_equal_decimal_values_preserve_spelling_compatibility(self):
        pairs = (("1.00000000000000001", "1.00000000000000001"),
                 ("1." + "0" * 50 + "1", "1." + "0" * 50 + "10"),
                 ("1.2500", "125e-2"), ("1e-10000", "10e-10001"),
                 ("0.000", "0e-20"), ("-0.00", "-0e-20"))
        for values in pairs:
            with self.subTest(values=values):
                result = self.run_measurement_check(*values)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "report_consistent=true returned=2 next_unentered=3")
                self.assertEqual(result.stderr, "")

    def test_nested_decimal_comparison_preserves_json_structure(self):
        pairs = (("1.00000000000000001", "1.00000000000000002"),
                 ("1", "1.0"), ("true", "1"), ("-0.0", "0.0"),
                 ('"1.0"', "1.0"), ('{"decimal": "1.25"}', "1.25"))
        for values in pairs:
            with self.subTest(values=values):
                result = self.run_measurement_check(*('{"nested": [' + value + ']}' for value in values))
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), "UNVERIFIED: earlier callback records changed")

    def test_decimal_comparison_ignores_object_key_order(self):
        result = self.run_measurement_check(
            '{"number": 1.2500, "other": [true, null]}',
            '{"other": [true, null], "number": 125e-2}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

    def test_unsupported_decimal_exponent_is_reported_without_traceback(self):
        for side in (0, 1):
            with self.subTest(side=side):
                documents = [json.dumps(report(1)), json.dumps(report(2))]
                documents[side] = '{"measurement": 1e-999999999999999999999999, ' + documents[side][1:]
                result = self.run_raw_check(*documents)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(), "UNVERIFIED: report decimal exponent exceeds supported range")


if __name__ == "__main__":
    unittest.main()
