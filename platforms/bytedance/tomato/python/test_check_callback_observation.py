"""Consistency checks use synthetic data; they do not execute native code."""
from copy import deepcopy
from pathlib import Path
import hashlib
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


def sample_with_dispatch():
    report = sample()
    report["dispatch_after_return"] = dict(
        instruction_count=2, instruction_trace=["main:0x108", "main:0x10c"],
        write_observations=[dict(PC="main:0x108", address=4088, width=8, phase="dispatch")],
        allocator_event_count=11, live_allocation_count=4)
    return report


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

    def test_callback_write_phase_when_recorded(self):
        report = sample()
        report["return"]["write_observations"][0]["phase"] = "callback"
        self.assertTrue(check(report, 3)["report_consistent"])
        for phase in ("dispatch", None, 1, ""):
            report["return"]["write_observations"][0]["phase"] = phase
            with self.subTest(phase=phase), self.assertRaises(ValueError):
                check(report, 3)

    def test_parent_identity(self):
        candidate = sample()
        parent = dict(callback=2, next_boundary=deepcopy(candidate["entry"]["boundary"]),
                      **{"return": dict(returned=True)})
        check(candidate, 3, parent)
        parent["next_boundary"]["target_offset"] = "0x404"
        with self.assertRaises(ValueError):
            check(candidate, 3, parent)

    def test_valid_dispatch(self):
        self.assertTrue(check(sample_with_dispatch(), 3)["report_consistent"])

    def test_dispatch_must_match_recorded_trace(self):
        for field, value in (("instruction_count", 0), ("instruction_count", True),
                             ("instruction_trace", None), ("instruction_trace", []),
                             ("instruction_trace", ["main:0x108", None]),
                             ("write_observations", None)):
            report = sample_with_dispatch()
            report["dispatch_after_return"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                check(report, 3)
        report = sample_with_dispatch()
        report["dispatch_after_return"] = None
        with self.assertRaises(ValueError):
            check(report, 3)

    def test_dispatch_cannot_execute_next_callback(self):
        for field in ("callsite_offset", "wrapper_offset", "target_offset"):
            report = sample_with_dispatch()
            report["dispatch_after_return"]["instruction_trace"][1] = "main:" + report["next_boundary"][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(report, 3)

    def test_dispatch_writes_must_belong_to_dispatch(self):
        for field, value in (("PC", "main:0x999"), ("phase", "callback"),
                             ("address", True), ("width", 0)):
            report = sample_with_dispatch()
            report["dispatch_after_return"]["write_observations"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                check(report, 3)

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

    def test_cli_rejects_corrupt_dispatch(self):
        script = Path(__file__).with_name("check_callback_observation.py")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observation.json"
            report = sample_with_dispatch()
            report["dispatch_after_return"]["instruction_count"] = 0
            path.write_text(json.dumps(report), encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(script), str(path),
                                     "--returned", "3"], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("dispatch instruction count", result.stderr)

    def test_cli_parent_file_digest(self):
        script = Path(__file__).with_name("check_callback_observation.py")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observation.json"
            parent_path = Path(directory) / "parent.json"
            candidate = sample()
            parent = dict(callback=2, next_boundary=deepcopy(candidate["entry"]["boundary"]),
                          **{"return": dict(returned=True, x0=0)})
            original = (json.dumps(parent) + "\n").encode("utf-8")
            digest = hashlib.sha256(original).hexdigest()
            for case in ("matching", "changed_value", "changed_bytes", "invalid_digest", "null_digest"):
                candidate["entry"]["parent_report_sha256"] = digest
                parent_path.write_bytes(original)
                if case == "changed_value":
                    changed = deepcopy(parent)
                    changed["return"]["x0"] = 123
                    parent_path.write_text(json.dumps(changed), encoding="utf-8")
                elif case == "changed_bytes":
                    parent_path.write_bytes(original + b"\n")
                elif case == "invalid_digest":
                    candidate["entry"]["parent_report_sha256"] = "invalid"
                elif case == "null_digest":
                    candidate["entry"]["parent_report_sha256"] = None
                path.write_text(json.dumps(candidate), encoding="utf-8")
                result = subprocess.run([sys.executable, "-B", str(script), str(path), "--returned", "3",
                                         "--parent", str(parent_path)], capture_output=True, text=True, timeout=20)
                with self.subTest(case=case):
                    if case == "matching":
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(json.loads(result.stdout)["parent_file_digest_verified"])
                    else:
                        self.assertEqual(result.returncode, 1, result.stdout)
                        self.assertEqual(result.stdout, "")
                        self.assertIn("parent report digest", result.stderr)

    def test_cli_parent_without_digest_keeps_legacy_scope(self):
        script = Path(__file__).with_name("check_callback_observation.py")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "observation.json"
            parent_path = Path(directory) / "parent.json"
            candidate = sample()
            parent = dict(callback=2, next_boundary=deepcopy(candidate["entry"]["boundary"]),
                          **{"return": dict(returned=True)})
            path.write_text(json.dumps(candidate), encoding="utf-8")
            parent_path.write_text(json.dumps(parent), encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(script), str(path), "--returned", "3",
                                     "--parent", str(parent_path)], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(json.loads(result.stdout)["parent_file_digest_verified"])


if __name__ == "__main__":
    unittest.main()
