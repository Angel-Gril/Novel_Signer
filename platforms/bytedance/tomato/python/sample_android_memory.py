"""Collect bounded memory samples from this Windows PC and one connected Android device."""

import argparse
import ctypes
from datetime import datetime, timezone
import json
import re
import subprocess
import time


class MemoryStatus(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
        (name, ctypes.c_uint64) for name in (
            "total_phys", "avail_phys", "total_pagefile", "avail_pagefile",
            "total_virtual", "avail_virtual", "avail_extended_virtual",
        )
    ]


def windows_memory():
    status = MemoryStatus()
    status.length = ctypes.sizeof(status)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise OSError("GlobalMemoryStatusEx failed")
    return {"total_kib": status.total_phys // 1024, "available_kib": status.avail_phys // 1024}


def android_memory(data):
    values = {}
    for line in data.splitlines():
        key, _, value = line.partition(b":")
        if key not in (b"MemTotal", b"MemAvailable"):
            continue
        match = re.fullmatch(rb"\s*(\d+)\s+kB\s*", value)
        if not match or key in values:
            raise ValueError("invalid or duplicate meminfo field")
        values[key] = int(match[1])
    if len(values) != 2 or not 0 <= values[b"MemAvailable"] <= values[b"MemTotal"] or not values[b"MemTotal"]:
        raise ValueError("missing or inconsistent meminfo fields")
    return {"total_kib": values[b"MemTotal"], "available_kib": values[b"MemAvailable"]}


def sample(adb):
    start = time.monotonic()
    row = {"started_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds")}
    row["windows_pc"] = windows_memory()
    try:
        result = subprocess.run([*adb, "shell", "cat", "/proc/meminfo"], capture_output=True,
                                check=True, timeout=5)
        row["android"] = android_memory(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        row["android"] = None
        row["android_error"] = type(exc).__name__
    row["elapsed_ms"] = round((time.monotonic() - start) * 1000)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="ADB serial or host:port of a connected device")
    parser.add_argument("--server-port", type=int, help="local ADB server port")
    parser.add_argument("--count", type=int, default=1, help="number of samples (default: 1)")
    parser.add_argument("--interval", type=int, default=5, help="seconds between sample starts (default: 5)")
    args = parser.parse_args()
    if args.count < 1 or args.interval < 1 or (args.server_port is not None and not 1 <= args.server_port <= 65535):
        parser.error("count and interval must be positive; server port must be in 1..65535")
    adb = ["adb"]
    if args.server_port is not None:
        adb.extend(["-P", str(args.server_port)])
    adb.extend(["-s", args.serial])
    complete = True
    for index in range(args.count):
        start = time.monotonic()
        try:
            row = sample(adb)
        except (AttributeError, OSError):
            parser.exit(1, "Windows memory counters unavailable\n")
        print(json.dumps(row), flush=True)
        complete = complete and row["android"] is not None
        if index + 1 < args.count:
            time.sleep(max(0, args.interval - (time.monotonic() - start)))
    return 0 if complete else 1


if __name__ == "__main__":
    raise SystemExit(main())
