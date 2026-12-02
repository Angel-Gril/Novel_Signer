"""Verify an instrumentation receipt followed by an immediate Android main-buffer dump."""

import argparse
from pathlib import Path
import re

from verify_reader_archive_parser_calls import microseconds


def receipt(text):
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
    return fields, lines[split + 1:]


def verify_gate(text):
    fields, tail = receipt(text)
    if any(line.strip() for line in tail):
        raise ValueError("unexpected data after gate receipt")
    expected = {f"{source}_channel": "update_64" for source in ("asset", "properties", "context")}
    expected.update(local_test_channel="false", initial_level="4", initial_gate="false",
                    restored_level="4", restored_gate="false")
    for level, enabled in ((2, "true"), (3, "true"), (4, "false")):
        expected[f"debug_at_{level}"] = expected[f"gate_at_{level}"] = enabled
    pid = int(fields.pop("pid"))
    if pid <= 0 or fields != expected:
        raise ValueError("unexpected channel, logging threshold or restored state")
    return pid


def verify(text):
    fields, log = receipt(text)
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
    for line in log:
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
    parser.add_argument("--gate", action="store_true", help="verify inspectGate instrumentation results")
    parser.add_argument("receipts", type=Path, nargs="+")
    args = parser.parse_args()
    texts = [path.read_text(encoding="utf8") for path in args.receipts]
    if args.gate:
        processes = [verify_gate(text) for text in texts]
        if len(set(processes)) != len(processes):
            raise ValueError("repeated test process")
        print(f"verified_runs={len(processes)} channel=update_64 gate_at_levels_4_3_2=false,true,true")
    else:
        identities = [verify(text) for text in texts]
        if any(len(set(values)) != len(identities) for values in zip(*identities)):
            raise ValueError("repeated process or run identifier")
        print(f"verified_runs={len(identities)} writer_errors_by_phase=0,1,0")
