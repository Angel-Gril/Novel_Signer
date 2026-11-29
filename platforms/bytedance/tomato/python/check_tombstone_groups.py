"""Group Android native crash reports by the first N frames of the faulting thread."""

import argparse
from contextlib import nullcontext
import gzip
import hashlib
import json
import re
import zlib
from pathlib import Path, PurePosixPath


FRAME = re.compile(r"#([0-9]+)\s+pc\s+([0-9a-fA-F]+)\s+(/.+?)(?:\s+\(.*)?")


def read_frame(lines, index):
    line = lines.readline().decode("utf-8", errors="surrogateescape").strip()
    frame = FRAME.fullmatch(line)
    if not frame or frame[1] != f"{index:02d}":
        raise ValueError(f"expected a file-backed frame #{index:02d} in the faulting backtrace")
    build = re.search(r"\(BuildId: ([0-9a-fA-F]+)\)", line)
    return frame[3], int(frame[2], 16), build[1].lower() if build else None


def crash_site(lines, process):
    metadata = {}
    header = {}
    in_tombstone = False
    for raw in lines:
        line = raw.decode("utf-8", errors="surrogateescape").strip()
        if line.startswith("*** ***"):
            if in_tombstone:
                raise ValueError("multiple tombstone headers before faulting backtrace")
            in_tombstone = True
            continue
        if not in_tombstone:
            key, _, value = line.partition(": ")
            if key in ("Process", "PID"):
                if key in metadata:
                    raise ValueError("duplicate DropBox identity field")
                metadata[key] = value
            continue
        if line.startswith("---"):
            raise ValueError("faulting thread has no backtrace")
        if line == "backtrace:":
            break
        if match := re.fullmatch(r"ABI: '([^']+)'", line):
            key, value = "abi", match[1]
        elif match := re.fullmatch(r"pid: (\d+), tid: (\d+), name: .*?\s+>>> (.+?) <<<", line):
            key, value = "thread", match.groups()
        elif match := re.match(r"signal \d+ \((\w+)\), code -?\d+ \((\w+)\)(?:,|$)", line):
            key, value = "signal", match.groups()
        else:
            continue
        if key in header:
            raise ValueError("duplicate faulting thread header field")
        header[key] = value
    else:
        raise ValueError("missing faulting backtrace")

    if header.keys() != {"abi", "thread", "signal"}:
        raise ValueError("incomplete faulting thread header")
    pid, tid, name = header["thread"]
    if metadata:
        if metadata.get("PID") != pid or metadata.get("Process") != process:
            raise ValueError("DropBox identity differs from PID or requested process")
        if name == "<pre-initialized>":
            name = metadata["Process"]
    if name != process:
        raise ValueError("faulting thread belongs to a different process")
    site = (header["abi"], *header["signal"], *read_frame(lines, 0))
    return site, pid == tid


def group_reports(paths, process, frame_count=1):
    if frame_count < 1:
        raise ValueError("frame count must be positive")
    groups = {}
    seen = set()
    for number, path in enumerate(paths, 1):
        try:
            with path.open("rb") as file:
                compressed = file.read(2) == b"\x1f\x8b"
                file.seek(0)
                source = gzip.GzipFile(fileobj=file) if compressed else nullcontext(file)
                with source as stream:
                    checksum = hashlib.sha256()
                    for block in iter(lambda: stream.read(65536), b""):
                        checksum.update(block)
                    digest = checksum.digest()
                    if digest in seen:
                        raise ValueError("duplicate report contents")
                    stream.seek(0)
                    site, main = crash_site(stream, process)
                    callers = tuple(read_frame(stream, i) for i in range(1, frame_count))
        except (ValueError, OSError, EOFError, zlib.error) as error:
            raise ValueError(f"input {number}: {error}") from error
        seen.add(digest)
        abi, signal, code, module, _, _ = site
        group = groups.setdefault((site, callers), dict(abi=abi, signal=signal, code=code,
                                                        module=PurePosixPath(module).name, inputs=[], main_threads=0))
        group["inputs"].append(number)
        group["main_threads"] += int(main)
    return list(groups.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--process", required=True, help="exact Android process name")
    parser.add_argument("--frames", type=int, default=1, metavar="N",
                        help="compare the first N consecutive file-backed frames in each report (default: 1)")
    parser.add_argument("reports", type=Path, nargs="+", help="plain or gzip tombstones or native DropBox reports")
    args = parser.parse_args()
    try:
        groups = group_reports(args.reports, args.process, args.frames)
    except ValueError as error:
        parser.exit(1, f"UNVERIFIED: {error}\n")
    print(json.dumps(groups))


if __name__ == "__main__":
    main()
