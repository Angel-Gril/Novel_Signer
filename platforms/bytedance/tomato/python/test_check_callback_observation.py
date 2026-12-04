"""Consistency checks use synthetic data; they do not execute native code."""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest

from check_callback_observation import check


def sample():
    boundary = dict(callsite_offset="0x100", cursor_offset="0x200",
                    wrapper_offset="0x300", target_offset="0x400",
                    VM_callback_executed=False, wrapper_entered=False, target_entered=False,
                    target_and_wrapper_in_executable_library_segments=True,
                    wrapper_code_matches_original_library=True,
                    target_code_matches_original_library=True)
    following = dict(boundary, cursor_offset="0x208")
    return dict(callback=3, entry=dict(boundary=boundary), next_boundary=following,
                source_sha256="a" * 64,
                **{"return": dict(returned=True, return_pc="0x104", sp_restored=True,
                                  x19_x29_restored=True, wrapper_entries=1, target_entries=1,
                                  instruction_observation_scope="wrapper_entry_through_VM_resume",
                                  instruction_observation_count=3,
                                  instruction_trace=["main:0x300", "main:0x400", "main:0x104"],
                                  native_write_count=1,
                                  write_observations=[dict(PC="main:0x400", address=4096, width=8)],
                                  allocator_event_count_before=10, allocator_event_count_after=11,
                                  new_allocator_events=[["free", 8192]],
                                  live_allocation_count_before=5, live_allocation_count_after=4)})


class ObservationTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(check(sample(), 3)["next_unentered"], 4)

    def test_zero_counter_with_nonempty_trace_rejected(self):
        report = sample()
        report["return"]["instruction_observation_count"] = 0
        with self.assertRaises(ValueError):
            check(report, 3)

    def test_failures(self):
        cases = [
            ("callback", None, True),
            ("next_boundary", None, None),
            ("return", "returned", False),
            ("return", "sp_restored", 1),
            ("return", "x19_x29_restored", False),
            ("return", "wrapper_entries", True),
            ("return", "target_entries", 2),
            ("return", "return_pc", "0x108"),
            ("return", "native_write_count", 0),
            ("return", "instruction_observation_scope", "including_dispatch"),
            ("return", "allocator_event_count_after", 10),
            ("return", "new_allocator_events", [["free", True]]),
            ("return", "live_allocation_count_after", 5),
            ("source_sha256", None, "invalid"),
        ]
        for owner, field, value in cases:
            with self.subTest(owner=owner, field=field):
                report = sample()
                if field is None:
                    report[owner] = value
                else:
                    report[owner][field] = value
                with self.assertRaises(ValueError):
                    check(report, 3)

    def test_next_cannot_be_entered_or_reuse_cursor(self):
        for field, value in [("wrapper_entered", True), ("target_entered", None),
                             ("cursor_offset", "0x200")]:
            report = sample()
            report["next_boundary"][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(report, 3)

    def test_trace_identity_and_order(self):
        for trace in (["main:0x400", "main:0x300", "main:0x104"],
                      ["main:0x300", "main:0x400", "main:0x400", "main:0x104"],
                      ["main:0x300", "main:0x400", "main:0x108"]):
            report = sample()
            report["return"]["instruction_trace"] = trace
            report["return"]["instruction_observation_count"] = len(trace)
            with self.subTest(trace=trace), self.assertRaises(ValueError):
                check(report, 3)

    def test_write_must_reference_observed_pc(self):
        report = sample()
        report["return"]["write_observations"][0]["PC"] = "main:0x999"
        with self.assertRaises(ValueError):
            check(report, 3)

    def test_parent_identity(self):
        candidate = sample()
        parent = dict(callback=2, next_boundary=deepcopy(candidate["entry"]["boundary"]),
                      **{"return": dict(returned=True)})
        check(candidate, 3, parent)
        parent["next_boundary"]["target_offset"] = "0x404"
        with self.assertRaises(ValueError):
            check(candidate, 3, parent)

    def test_cli_valid_and_corrupt_and_missing(self):
        script = Path(__file__).with_name("check_callback_observation.py")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observation.json"
            for count, expected in ((3, 0), (0, 1)):
                report = sample()
                report["return"]["instruction_observation_count"] = count
                path.write_text(json.dumps(report), encoding="utf-8")
                result = subprocess.run([sys.executable, "-B", str(script), str(path),
                                         "--returned", "3"], capture_output=True,
                                        text=True, timeout=20)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected:
                    self.assertEqual(result.stdout, "")
            path.unlink()
            result = subprocess.run([sys.executable, "-B", str(script), str(path),
                                     "--returned", "3"], capture_output=True,
                                    text=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
