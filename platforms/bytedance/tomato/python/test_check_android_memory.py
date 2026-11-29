from contextlib import redirect_stdout
from io import StringIO
import json
import subprocess
import unittest
from unittest.mock import patch

import sample_android_memory as sampler


MEMINFO = b"MemTotal:    2048000 kB\nMemFree: 350000 kB\nMemAvailable: 825000 kB\n"


class MemoryTests(unittest.TestCase):
    def test_reads_available_and_total_in_kib(self):
        self.assertEqual(sampler.android_memory(MEMINFO),
                         {"total_kib": 2048000, "available_kib": 825000})

    def test_requires_consistent_unambiguous_fields(self):
        for data in (b"", MEMINFO.replace(b"MemAvailable", b"Other"), MEMINFO + b"MemTotal: 1 kB\n",
                     MEMINFO.replace(b"kB", b"MB"), MEMINFO.replace(b"825000", b"3000000")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                sampler.android_memory(data)

    def test_continues_after_an_adb_failure(self):
        args = ["sample", "--serial", "example", "--server-port", "5038", "--count", "2", "--interval", "1"]
        command = ["adb", "-P", "5038", "-s", "example", "shell", "cat", "/proc/meminfo"]
        results = [subprocess.CalledProcessError(1, command), subprocess.CompletedProcess(command, 0, MEMINFO)]
        host = {"total_kib": 4000000, "available_kib": 1234567}
        out = StringIO()
        with (patch.object(sampler, "windows_memory", return_value=host),
              patch.object(sampler.subprocess, "run", side_effect=results) as adb,
              patch.object(sampler.time, "sleep"), patch("sys.argv", args), redirect_stdout(out)):
            self.assertEqual(sampler.main(), 1)
        rows = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual([row["windows_pc"] for row in rows], [host, host])
        self.assertIsNone(rows[0]["android"])
        self.assertIn("android_error", rows[0])
        self.assertEqual(rows[1]["android"]["available_kib"], 825000)
        for call in adb.call_args_list:
            self.assertEqual(call.args[0], command)
