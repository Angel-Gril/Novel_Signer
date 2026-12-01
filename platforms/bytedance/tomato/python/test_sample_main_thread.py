import csv
import io
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest


SAMPLER = Path(__file__).resolve().parents[1] / "sample_main_thread.sh"
SHELL = shutil.which("sh")


@unittest.skipUnless(SHELL, "requires a POSIX shell")
class MainThreadSamples(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.task = self.root / "proc/123/task/123"
        self.task.mkdir(parents=True)
        self.switch = self.root / "proc/sys/kernel/sched_schedstats"
        self.switch.parent.mkdir(parents=True)
        self.switch.write_bytes(b"1\n")
        (self.root / "proc/uptime").write_bytes(b"9.12 46.32\n")
        (self.task / "cmdline").write_bytes(b"sample.reader\0extra\0")
        # Fields 14, 15 and 22 are user time, system time and the task start time.
        stat = "123 (reader ) test) R " + "0 " * 10 + "37 5 " + "0 " * 6 + "861\n"
        (self.task / "stat").write_bytes(stat.encode())
        (self.task / "schedstat").write_bytes(b"420000 9000 16\n")
        shutil.copyfile(SAMPLER, self.root / "sampler.sh")

    def sample(self, sleep_action=":", count=1, options=(), found="123"):
        command = (
            'export PROCFS_ROOT="$PWD/proc"\n'
            f'pidof() {{ printf "{found}\\n"; }}\n'
            f'sleep() {{ {sleep_action}; }}\n'
            '. ./sampler.sh'
        )
        return subprocess.run([SHELL, "-c", command, "test", *options, "sample.reader", str(count)],
                              cwd=self.root, capture_output=True, text=True, timeout=15)

    def test_collects_thread_counters_in_two_rows(self):
        result = self.sample("printf '820000 21000 23\\n' > schedstat", 2)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = list(csv.DictReader(io.StringIO(result.stdout)))
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0]["pid"], rows[0]["start_ticks"], rows[0]["state"]), ("123", "861", "R"))
        self.assertEqual((rows[0]["user_ticks"], rows[0]["system_ticks"]), ("37", "5"))
        self.assertEqual(int(rows[1]["runtime_ns"]) - int(rows[0]["runtime_ns"]), 400000)
        self.assertEqual(int(rows[1]["runqueue_ns"]) - int(rows[0]["runqueue_ns"]), 12000)

    def test_optional_counters(self):
        for setting, schedstat, expected in (
            (b"0\n", b"420000 0 16\n", ("420000", "NA")),
            (None, b"420000 0 16\n", ("420000", "NA")),
            (b"1\n", None, ("NA", "NA")),
            (b"1\n", b"partial\n", ("NA", "NA")),
        ):
            with self.subTest(setting=setting, schedstat=schedstat):
                for file, data in ((self.switch, setting), (self.task / "schedstat", schedstat)):
                    if data is None:
                        file.unlink(missing_ok=True)
                    else:
                        file.write_bytes(data)
                result = self.sample()
                self.assertEqual(result.returncode, 0, result.stderr)
                row, = csv.DictReader(io.StringIO(result.stdout))
                self.assertEqual((row["runtime_ns"], row["runqueue_ns"]), expected)
                self.assertEqual(row["user_ticks"], "37")

    def test_incomplete_capture_preserves_first_row(self):
        result = self.sample("rm stat", 2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("capture incomplete", result.stderr)
        self.assertEqual(len(list(csv.DictReader(io.StringIO(result.stdout)))), 1)

    def test_wrong_process_is_rejected(self):
        (self.task / "cmdline").write_bytes(b"sample.other\0")
        result = self.sample()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("process name", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_selects_one_of_multiple_processes_by_pid(self):
        self.assertIn("expected one PID", self.sample(found="123 456").stderr)
        result = self.sample(options=("--pid", "123"), found="123 456")
        self.assertEqual(result.returncode, 0, result.stderr)
        row, = csv.DictReader(io.StringIO(result.stdout))
        self.assertEqual(row["pid"], "123")

    def test_explicit_pid_still_checks_identity(self):
        (self.task / "cmdline").write_bytes(b"sample.other\0")
        for pid, message in (("123", "process name"), ("../123", "positive integer"), ("0", "positive integer")):
            with self.subTest(pid=pid):
                result = self.sample(options=("--pid", pid))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(result.stdout, "")
