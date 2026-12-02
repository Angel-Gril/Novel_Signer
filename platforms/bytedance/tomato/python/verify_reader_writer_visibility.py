"""Verify an instrumentation receipt followed by an immediate Android main-buffer dump."""

import argparse
from pathlib import Path
import re

from verify_reader_archive_parser_calls import microseconds


def verify(text):
    fields = {}
    lines = text.splitlines()
    split = lines.index("INSTRUMENTATION_CODE: -1")
    for line in lines[:split]:
        if not line.strip():
            continue
        match = re.fullmatch(r"INSTRUMENTATION_RESULT: (\w+)=(.+)", line)
        if not match or match[1] in fields:
            raise ValueError("invalid instrumentation result")
        fields[match[1]] = match[2]
    if (fields["ready_before"] != "false" or fields["debug_initial"] != "false"
            or fields["writer"] != "com.dragon.read.component.base.NsBaseDependImpl$b"
            or not re.fullmatch("[a-f0-9]{8}", fields["run"])):
        raise ValueError("unexpected writer or initial state")
    pid, tid = int(fields["pid"]), int(fields["tid"])
    if pid <= 0 or tid <= 0 or pid == tid:
        raise ValueError("unexpected instrumentation thread")
    run = fields["run"]
    expected = [f"before {run}-0", f"after {run}-0", f"before {run}-1",
                "sign check error", f"after {run}-1", f"before {run}-2", f"after {run}-2"]
    observed = []
    stamps = []
    for line in lines[split + 1:]:
        row = re.fullmatch(r"\s*(\d+\.\d{6})\s+(\d+)\s+(\d+)\s+(\w)\s+(\w+)\s*:\s?(.*)", line)
        if not row or int(row[2]) != pid:
            continue
        tag, msg = row[5], row[6]
        if not ((tag == "ReaderWriterProbe" and run in msg)
                or (tag == "UpdateHelper" and msg == "sign check error")):
            continue
        if row[4] != "E" or int(row[3]) not in (tid, tid & 0xffff):
            raise ValueError("wrong log priority or thread")
        observed.append(msg)
        stamps.append(microseconds(row[1]))
    if observed != expected or stamps != sorted(stamps):
        raise ValueError("expected six ordered controls and one error in the debug-on phase")
    return pid, run


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipts", type=Path, nargs="+")
    args = parser.parse_args()
    identities = [verify(path.read_text(encoding="utf8")) for path in args.receipts]
    if any(len(set(values)) != len(identities) for values in zip(*identities)):
        raise ValueError("repeated process or run identifier")
    print(f"verified_runs={len(identities)} writer_errors_by_phase=0,1,0")
