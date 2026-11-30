"""Measure UID traffic around a tap, Back key, or idle window using Android 13 netstats."""

import argparse
import json
import re
import subprocess


# Filter on the device: keep untagged accounting rows from "UID stats" only.
FILTER = r"""
/^UID stats:/ { section = 1; next }
/^[^[:space:]]/ { section = 0 }
section && / uid=/ {
    keep = $0 ~ (" uid=" uid " set=(DEFAULT|FOREGROUND) tag=0x0[[:space:]]*$")
    set = ($0 ~ / set=FOREGROUND /) ? "FOREGROUND" : "DEFAULT"
}
section && keep && $1 ~ /^st=/ { print set, $0 }
"""
FIELDS = ("rx_bytes", "rx_packets", "tx_bytes", "tx_packets")
ROW = re.compile(r"(DEFAULT|FOREGROUND)\s+st=(\d+) rb=(\d+) rp=(\d+) tb=(\d+) tp=(\d+) op=\d+")


def parse_snapshot(text):
    lines = text.strip().splitlines()
    if len(lines) < 4 or lines[1] != "Forced poll":
        raise ValueError("missing forced poll or UID history")
    times = []
    for line in (lines[0], lines[2]):
        if not re.fullmatch(r"\d{10}\.\d{3}", line):
            raise ValueError("unexpected device timestamp")
        times.append(int(line.replace(".", "")))
    buckets = {}
    for line in lines[3:]:
        row = ROW.fullmatch(line.strip())
        if not row:
            raise ValueError("unexpected UID history row")
        key = row[1] + "/" + row[2]
        counters = buckets.setdefault(key, [0] * len(FIELDS))
        for i, value in enumerate(row.groups()[2:]):
            counters[i] += int(value)
    return {"poll_ms": times, "buckets": buckets}


def measure(uid, seconds, tap=None, *, back=False):
    if type(uid) is not int or uid <= 0 or type(seconds) is not int or not 1 <= seconds <= 60:
        raise ValueError("expected a positive Android UID and a window of 1 to 60 seconds")
    if tap is not None and (len(tap) != 2 or any(type(n) is not int or n < 0 for n in tap)):
        raise ValueError("expected two nonnegative screen coordinates")
    if type(back) is not bool or (back and tap is not None):
        raise ValueError("select only one screen action")
    action = "true"
    if back:
        action = "input keyevent KEYCODE_BACK"
    elif tap is not None:
        action = f"input tap {tap[0]} {tap[1]}"
    script = f"""set -e
snapshot() {{
    date +%s.%3N
    dumpsys netstats --poll
    date +%s.%3N
    dumpsys netstats detail | awk -v uid={uid} '{FILTER}'
}}
snapshot
echo ACTION
date +%s.%3N
{action}
date +%s.%3N
sleep {seconds}
echo END
snapshot
"""
    result = subprocess.run(["adb", "shell", "sh"], input=script.encode("ascii"),
                            capture_output=True, check=True, timeout=seconds + 60)
    output = result.stdout.decode("ascii").replace("\r", "")
    first, rest = output.split("\nACTION\n")
    action_text, last = rest.split("\nEND\n")
    before, after = map(parse_snapshot, (first, last))
    action_ms = [int(s.replace(".", "")) for s in action_text.splitlines()]
    times = before["poll_ms"] + action_ms + after["poll_ms"]
    if len(action_ms) != 2 or times != sorted(times):
        raise ValueError("unexpected action or poll timestamps")
    old, new = before["buckets"], after["buckets"]
    if not old.keys() <= new.keys():
        raise ValueError("UID history lost buckets during the window")
    totals = [0] * len(FIELDS)
    for key, counters in new.items():
        prior = old.get(key, [0] * len(FIELDS))
        for i, value in enumerate(counters):
            if value < prior[i]:
                raise ValueError("UID counter decreased")
            totals[i] += value - prior[i]
    return {"uid": uid, "seconds": seconds, "tap": tap, "back": back, "before": before, "after": after,
            "action_ms": action_ms, "delta": dict(zip(FIELDS, totals))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("uid", type=int)
    parser.add_argument("--seconds", type=int, default=6)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--tap", type=int, nargs=2, metavar=("X", "Y"))
    actions.add_argument("--back", action="store_true")
    args = parser.parse_args()
    print(json.dumps(measure(args.uid, args.seconds, args.tap, back=args.back)))
