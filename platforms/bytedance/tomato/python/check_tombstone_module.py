"""Count a module's mappings and stack frames in full Android 9 text tombstones."""

import argparse
from io import BytesIO
import json
from pathlib import Path
import re

from check_tombstone_groups import crash_site


THREAD_DIVIDER = re.compile(rb"(?m)^---(?: ---){15}$")
IDENTITY = re.compile(rb"(?m)^pid: (\d+), tid: (\d+), name: [^\n]*?\s+>>> ([^\n]+?) <<<$")
FRAME = re.compile(rb"\s*#(\d+)\s+pc\s+[\da-fA-F]+\s+(.+)")
MAP_HEADER = re.compile(rb"(?m)^memory map \((\d+) entries\):(?: \(fault address prefixed with --->\))?$")
MAP_ROW = re.compile(rb"\s*(?:--->\s*)?[\da-fA-F']+-[\da-fA-F']+\s+[r-][w-][x-]\s+"
                     rb"[\da-fA-F]+\s+[\da-fA-F]+(?:\s+(.+))?\s*")
MAP_ANNOTATIONS = re.compile(rb"(?: \((?:deleted|BuildId: [\da-fA-F]+|load bias 0x[\da-fA-F]+)\))*$")


def frame_matches(label, module):
    if label == module:
        return True
    if not label.startswith(module + b" ("):
        return False
    # Symbols can contain nested parentheses. Text between annotations belongs to the filename.
    depth = 0
    for fragment in re.findall(rb"[()]|[^()]+", label[len(module):]):
        if fragment == b"(":
            depth += 1
        elif fragment == b")":
            depth -= 1
            if depth < 0:
                return False
        elif depth == 0 and fragment.strip():
            return False
    return depth == 0


def mapping_counts(section, module):
    section = section.partition(b"\n---------")[0]
    header = MAP_HEADER.search(section)
    if header is None:
        raise ValueError("missing memory map table")
    expected = int(header[1])
    total = hits = 0
    for line in section[header.end() + 1:].splitlines():
        if not line.strip() or line.startswith((b"---------", b"open files:")):
            break
        if re.fullmatch(rb"--->Fault address falls at [\da-fA-F'x]+ (?:before|after|between) .+", line):
            continue
        row = MAP_ROW.fullmatch(line)
        if row is None:
            raise ValueError("malformed memory map row")
        total += 1
        name = MAP_ANNOTATIONS.sub(b"", (row[1] or b"").rstrip())
        hits += name == module
    if total != expected:
        raise ValueError(f"expected {expected} memory map rows, found {total}")
    return total, hits


def summarize(raw, process, module):
    if not module.startswith("/"):
        raise ValueError("module must be an absolute Android path")
    module = module.encode()
    process_name = process.encode()
    raw = raw.replace(b"\r\n", b"\n")
    crash_site(BytesIO(raw), process)
    sections = THREAD_DIVIDER.split(raw)
    total_maps, module_maps = mapping_counts(sections[0], module)
    frame_counts = []
    tids = set()
    pid = None
    for section in sections:
        header, marker, trace = section.partition(b"\nbacktrace:\n")
        identity = IDENTITY.search(header)
        if (not marker or identity is None or identity[3] != process_name
                or IDENTITY.search(section, identity.end()) or b"\nbacktrace:\n" in trace):
            raise ValueError("missing or conflicting thread identity or backtrace")
        if pid is None:
            pid = identity[1]
        if identity[1] != pid or identity[2] in tids:
            raise ValueError("different PID or repeated TID in thread sections")
        tids.add(identity[2])
        frames = trace.partition(b"\n\n")[0].splitlines()
        if not frames:
            raise ValueError("empty thread backtrace")
        hits = 0
        for number, line in enumerate(frames):
            frame = FRAME.fullmatch(line)
            if frame is None or int(frame[1]) != number:
                raise ValueError(f"expected consecutive stack frame #{number:02d}")
            hits += frame_matches(frame[2].rstrip(), module)
        frame_counts.append(hits)
    return dict(threads=len(tids), map_rows=total_maps, module_maps=module_maps,
                fault_frames=frame_counts[0], other_threads=sum(n > 0 for n in frame_counts[1:]),
                other_frames=sum(frame_counts[1:]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--process", required=True)
    parser.add_argument("--module", required=True, help="full module path as recorded, without debuggerd annotations")
    parser.add_argument("reports", nargs="+", type=Path, help="uncompressed full text tombstones")
    args = parser.parse_args()
    results = []
    for number, path in enumerate(args.reports, 1):
        try:
            results.append(summarize(path.read_bytes(), args.process, args.module))
        except (OSError, ValueError) as error:
            parser.exit(1, f"UNVERIFIED: input {number}: {error}\n")
    print(json.dumps(results))


if __name__ == "__main__":
    main()
