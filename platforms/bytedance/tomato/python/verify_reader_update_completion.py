"""Read the cloud reader's update-directory, activity and package-session observations."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import re
from urllib.parse import urlsplit


STAMP = re.compile(r"\d+\.\d{3}")
FILE = re.compile(r"(\d+) /sdcard/Android/data/com\.dragon\.read/files/update/([^/]+)")
LOG = re.compile(r"^\s*(\d+\.\d{3})\s+(\d+)\s+\d+\s+[VDIWEF]\s+([^:]+?)\s*:\s?(.*)$")
DISABLED_NOTICE = re.compile(r"\((notify|cancel)Notification\)notification is disable, id = (\d+)")
SECTIONS = {"Active", "Finalized", "Historical", "Legacy"}
CANDIDATE = "update.apk.part"
CANDIDATE_SHA256 = "c2d331411e770c8b0973e9426b86990ec3426440b311478c2fefcf6a45896236"
MILLISECOND = Decimal("0.001")
DOWNLOADER_TAG = re.compile(r"\[MNetDownloader\|-?\d+\|(\w+)\]")
UPDATE_APK_NAME = re.compile(r"fanqie_update_64_v([0-9]+(?:\.[0-9]+){3})_[A-Za-z0-9_-]+\.apk")


def update_timeout(tag, message):
    component = DOWNLOADER_TAG.fullmatch(tag)
    if not component or "net::ERR_TTNET_APP_TIMED_OUT" not in message:
        return None
    _, marker, payload = message.partition("details=")
    if not marker:
        return None
    try:
        details, _ = json.JSONDecoder().raw_decode(payload.lstrip())
        if not isinstance(details, dict) or details.get("method") != "GET" or details.get("net_error") != -199:
            return None
        if not isinstance(details.get("url"), str):
            return None
        url = urlsplit(details["url"])
        name = UPDATE_APK_NAME.fullmatch(url.path.rsplit("/", 1)[-1])
        if url.scheme in {"http", "https"} and url.hostname and name:
            return {"component": component[1], "apk_version": name[1], "net_error": details["net_error"]}
    except ValueError:
        pass
    return None


def progress_after_timeout(rows, stamp):
    first = last = None
    for t, sizes in rows:
        if t <= stamp:
            continue
        size = sizes.get(CANDIDATE + ".tp")
        if size is None or (last is not None and size < last):
            break
        if first is None:
            first = size
        last = size
    if first is not None:
        return {"first_bytes": first, "last_bytes": last, "increase_bytes": last - first}
    return None


def polls(path):
    rows = []
    for line in path.read_text().splitlines():
        if STAMP.fullmatch(line):
            stamp = Decimal(line)
            if rows and stamp <= rows[-1][0]:
                raise ValueError("device clock did not advance between samples")
            rows.append((stamp, {}))
        else:
            entry = FILE.fullmatch(line)
            if not rows or not entry:
                raise ValueError("invalid directory sample")
            rows[-1][1][entry[2]] = int(entry[1])
    if not rows:
        raise ValueError("empty directory trace")
    return rows


def process_log_rows(path):
    for line in path.read_text(encoding="utf8", errors="replace").splitlines():
        match = LOG.match(line)
        if match:
            yield Decimal(match[1]), int(match[2]), match[3].strip(), match[4]


def log_rows(path):
    return [(t, tag, msg) for t, _, tag, msg in process_log_rows(path)]


def held_candidate(path, start, end, *, check_watch=False):
    opened, original, absent, target, checksum = path.read_text(encoding="utf8").splitlines()
    fields = r"(\d+\.\d{6}) (\d+) (\d+) (\d+) (\d+)"
    first = re.fullmatch("open " + fields, opened)
    last = re.fullmatch("absent " + fields, absent)
    digest = re.fullmatch(r"([0-9a-f]{64})  -", checksum)
    if not first or not last or not digest:
        raise ValueError("incomplete open descriptor capture")
    if first.group(2, 3) != last.group(2, 3):
        raise ValueError("descriptor device or inode changed")
    if not start <= Decimal(first[1]) <= Decimal(last[1]) < end + MILLISECOND:
        raise ValueError("descriptor observations outside update window")
    if not re.fullmatch(r"/(?:storage/emulated/0|sdcard)/Android/data/com\.dragon\.read/files/update/update\.apk\.part", original):
        raise ValueError("unexpected initial descriptor path")
    if not target.startswith("/"):
        raise ValueError("missing final descriptor path")
    result = {"links_at_open": int(first[4]), "links_after_disappearance": int(last[4]),
            "bytes_at_open": int(first[5]), "bytes_after_disappearance": int(last[5]),
            "original_path_marked_deleted": target == original + " (deleted)",
            "sha256_after_disappearance": digest[1], "matches_prior_candidate": digest[1] == CANDIDATE_SHA256}
    if check_watch:
        info = path.with_name("inode_watch.info").read_text(encoding="ascii").strip()
        watch = re.fullmatch(r"inotify wd:[0-9a-f]+ ino:([0-9a-f]+) sdev:([0-9a-f]+) mask:([0-9a-f]+)"
                             r" ignored_mask:[0-9a-f]+(?: [^\r\n]*)?", info)
        if not watch or int(watch[1], 16) != int(first[3]) or int(watch[3], 16) & 0xc00 != 0xc00:
            raise ValueError("file watch registration differs from held inode or required event mask")
        # fdinfo prints the kernel dev_t. Android stat uses Linux new_encode_dev.
        kernel_dev = int(watch[2], 16)
        major, minor = divmod(kernel_dev, 1 << 20)
        stat_device = (minor & 255) | (major << 8) | ((minor >> 8) << 20)
        if stat_device != int(first[2]):
            raise ValueError("file watch device differs from held descriptor")
        if path.with_name("inode_watch.err").read_bytes():
            raise ValueError("file watch reported an error")
        masks = []
        for line in path.with_name("inode_events.txt").read_text(encoding="ascii").splitlines():
            event = re.fullmatch(r"([eMDx]+)\t(/sdcard/Android/data/com\.dragon\.read/files/update/update\.apk\.part)", line)
            if not event:
                raise ValueError("unexpected file watch event or path")
            masks.append(event[1])
        result["inode_watch_events"] = masks
    return result


def sessions(path):
    result = {}
    group = None
    for line in path.read_text(encoding="utf8").splitlines():
        if line.endswith(" install sessions:"):
            group = line.split()[0]
            if group in result:
                raise ValueError("duplicate package session section")
            result[group] = []
        elif match := re.fullmatch(r"  (?:(Active|Finalized|Historical|Legacy) )?Session (\d+):", line):
            if group is None or (match[1] and match[1] != group):
                raise ValueError("session appears outside its package session section")
            result[group].append(int(match[2]))
    if set(result) != SECTIONS:
        raise ValueError("incomplete package session listing")
    return {section: sorted(ids) for section, ids in result.items()}


def transfer_identity(path, start, end, timeout_times):
    downloading, temp, named, held_name, pathname, absent, final_name, checksum = path.read_text().splitlines()
    stats = []
    stamps = []
    for phase, row in (("downloading", downloading), ("candidate", named), ("absent", absent)):
        m = re.fullmatch(phase + r" (\d+\.\d{6}) (\d+) (\d+) (\d+) (\d+)", row)
        if not m:
            raise ValueError("incomplete transfer descriptor record")
        stamps.append(Decimal(m[1]))
        stats.append(tuple(map(int, m.group(2, 3, 4, 5))))
    first, candidate, last = stats
    if not (start <= stamps[0] < stamps[1] < stamps[2] < end):
        raise ValueError("transfer observations outside marked window or out of order")
    if first[:2] != candidate[:2] or first[:2] != last[:2]:
        raise ValueError("held download descriptor changed identity")
    named_stat = re.fullmatch(r"pathname (\d+) (\d+) (\d+) (\d+)", pathname)
    digest = re.fullmatch(r"([0-9a-f]{64})  -", checksum)
    if not named_stat or not digest or not re.fullmatch(
            r"/(?:sdcard|storage/emulated/0)/Android/data/com\.dragon\.read/files/update/update\.apk\.part\.tp", temp):
        raise ValueError("incomplete download path, stat or checksum")
    final = temp.removesuffix(".tp")
    named_identity = tuple(map(int, named_stat.groups()))
    return {"candidate_is_held_download": named_identity[:2] == first[:2],
            "held_name_was_candidate": held_name == final,
            "final_name_was_deleted_candidate": final_name == final + " (deleted)",
            "bytes_at_open": first[3], "held_bytes_at_candidate": candidate[3], "candidate_bytes": named_identity[3],
            "held_bytes_after_removal": last[3], "links_after_removal": last[2],
            "held_digest_matches_reference_apk": digest[1] == CANDIDATE_SHA256,
            "update_timeouts_between_open_and_candidate": sum(
                stamps[0] + Decimal("0.000001") <= t and t + MILLISECOND <= stamps[1] for t in timeout_times)}


def marker_time(rows, name):
    times = [t for t, tag, msg in rows if tag == "UpdateWindow" and msg == name]
    if len(times) != 1:
        raise ValueError("expected one capture marker: " + name)
    return times[0]


def device_window(folder, marker, rows, *, readbacks=False):
    intervals = {}
    observed = []
    for phase in ("begin", "end", "control"):
        receipt = (folder / (phase + ".receipt")).read_text(encoding="ascii").strip()
        prefix = re.escape(marker) + (r"(?:_try[1-4])?" if readbacks else "") + "_" + phase
        match = re.fullmatch("(" + prefix + r") (\d+\.\d{6}) (\d+\.\d{6})", receipt)
        if not match:
            raise ValueError("invalid device receipt for " + phase)
        name = match[1]
        before, after = map(Decimal, match.group(2, 3))
        if after < before:
            raise ValueError("device clock reversed during " + phase)
        until = after + Decimal("0.000001")
        times = [t for t, tag, msg in rows if tag == "UpdateWindow" and msg == name]
        if readbacks:
            snapshot = log_rows(folder / (phase + ".log"))
            if len(snapshot) != 1 or snapshot[0][1:] != ("UpdateWindow", name):
                raise ValueError("invalid main-buffer readback for " + phase)
            if times and times != [snapshot[0][0]]:
                raise ValueError("continuous log conflicts with readback for " + phase)
        if times:
            observed.append(phase)
        if readbacks:
            times = [snapshot[0][0]]
        if times:
            if len(times) != 1 or times[0] >= until or times[0] + MILLISECOND <= before:
                raise ValueError("system log conflicts with device receipt for " + phase)
            before, until = max(before, times[0]), min(until, times[0] + MILLISECOND)
        intervals[phase] = (before, until)
    if intervals["begin"][1] > intervals["end"][0] or intervals["end"][1] > intervals["control"][0]:
        raise ValueError("overlapping device window markers")
    return intervals, observed


def directory_trace(path):
    changes = []
    controls = []
    times = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip():
            continue
        if line.startswith(("start_time ", "end_time ")):
            key, value = line.split(" ", 1)
            if key in times:
                raise ValueError("duplicate directory monitor timestamp")
            if STAMP.fullmatch(value):
                times[key] = Decimal(value)
            continue
        fields = line.strip().split("\t")
        if len(fields) != 3 or "o" in fields[0]:
            raise ValueError("incomplete directory event or queue overflow")
        mask, folder, name = fields
        if folder == "/sdcard/Android/data/com.dragon.read/files/update":
            changes.append({"mask": mask, "file": name})
        elif re.fullmatch(r"/sdcard/Download/update-control\.[\w-]+", folder):
            controls.append((mask, name))
        else:
            raise ValueError("unexpected directory event source")
    if controls.count(("n", "start")) < 2 or ("d", "stop") not in controls or ("d", "start") not in controls:
        raise ValueError("missing directory monitor controls")
    return changes, times


def directory_events(path):
    return directory_trace(path)[0]


def candidate_disappearance(segments, start, changes, monitor_times, parses, notices):
    latest_present = None
    bounds = []
    for rows in segments:
        for i in reversed(range(len(rows))):
            t, sizes = rows[i]
            if CANDIDATE in sizes:
                latest_present = t if latest_present is None else max(latest_present, t)
                if i + 2 < len(rows):
                    bounds.append((t, rows[i + 1][0], rows[i + 2][0], sizes[CANDIDATE]))
                break
    # An earlier disappearance can belong to a different appearance of the file.
    bounds = [bound for bound in bounds if bound[0] == latest_present]
    if not bounds:
        return None
    # Keep all three timestamps from a single collector. Each date precedes its scan.
    last_seen, first_absent, following, size = min(bounds, key=lambda b: b[2])
    until = following + MILLISECOND

    def order(t):
        if t + MILLISECOND <= last_seen:
            return "before"
        if t >= until:
            return "after"
        return "unresolved"

    masks = [event["mask"] for event in changes if event["file"] == CANDIDATE]
    monitor_start = monitor_times.get("start_time")
    monitor_end = monitor_times.get("end_time")
    covered = (monitor_start is not None and monitor_end is not None
               and monitor_start + MILLISECOND <= last_seen and until <= monitor_end)
    return {
        "file": CANDIDATE,
        "last_observed_bytes": size,
        "event": "deletion" if covered and masks in (["y", "d"], ["d"]) else "disappearance",
        "lower_ms_from_start_inclusive": int((last_seen - start) * 1000),
        "first_absent_scan_start_ms": int((first_absent - start) * 1000),
        "upper_ms_from_start_exclusive": int((until - start) * 1000),
        "last_parser_log_order": [{"pid": pid, "order": order(t)} for pid, t in sorted(parses.items())],
        "same_pid_notification_log_order": [
            {"pid": pid, "operation": op, "id": number, "ms_after_parse": int((t - parses[pid]) * 1000),
             "order": order(t)}
            for t, pid, op, number in sorted(notices, key=lambda row: row[0])
            if pid in parses and t >= parses[pid]
        ],
    }


def failure_notification_click(folder, notice_lines, key, posted_ms):
    click = json.loads((folder / "notification_click.json").read_bytes())
    handles = [m[1] for line in notice_lines if (m := re.match(
        r"contentIntent=PendingIntent\{[0-9a-f]+: PendingIntentRecord\{([0-9a-f]+) com\.dragon\.read startActivity\b", line))]
    if len(handles) != 1 or click["text"] != "下载更新失败":
        raise ValueError("missing failure notification click target")
    before, after = (click[name].splitlines() for name in ("pending_before", "pending_after"))
    intents = []
    for snapshot in (before, after):
        headers = [line.strip() for line in snapshot if "PendingIntentRecord{" in line]
        if len(headers) != 1 or not re.match(
                r"#\d+: PendingIntentRecord\{" + handles[0] + r" com\.dragon\.read startActivity\b", headers[0]):
            raise ValueError("pending intent does not match failure notification")
        requests = [line.strip().removeprefix("requestIntent=") for line in snapshot
                    if line.strip().startswith("requestIntent=")]
        if len(requests) != 1:
            raise ValueError("missing or ambiguous pending intent request")
        intents.append(requests[0])
    if intents[0] != intents[1] or "sent=true canceled=false" not in [line.strip() for line in after]:
        raise ValueError("failure notification action not confirmed")
    times = [t for t, tag, msg in log_rows(folder / "notification_click.log")
             if tag == "notification_clicked" and msg.startswith("[" + key + ",")]
    if len(times) != 1 or times[0] * 1000 < posted_ms:
        raise ValueError("missing, duplicate or stale system click event")
    if (not all(isinstance(click[k], str) and click[k] for k in ("activity_before", "activity_after"))
            or not isinstance(click["keys_after_tap"], list) or type(click["reader_warning_after_tap"]) is not bool):
        raise ValueError("invalid post-click observation")
    return {"ms_after_post": int(times[0] * 1000) - posted_ms, "request_intent_empty": intents[0] == "",
            "notification_dismissed": key not in click["keys_after_tap"],
            "same_foreground_activity": click["activity_before"] == click["activity_after"],
            "reader_warning_visible": click["reader_warning_after_tap"]}


def progress_samples(folder, key, created_ms, failure_ms):
    values = []
    header = re.compile(r"NotificationRecord\(.* key=" + re.escape(key)
                        + r": Notification\(channel=update_channel_01 ")
    files = sorted(folder.glob("*.txt"))
    for index, path in enumerate(files):
        fields = [line.strip() for line in path.read_text(encoding="utf8").splitlines() if line.strip()]
        headers = [line for line in fields if line.startswith("NotificationRecord(")]
        if (path.name != f"{index:05d}.txt" or len(headers) != 1
                or fields[0] != headers[0] or not header.match(headers[0])):
            raise ValueError("invalid progress notification sequence or key")

        def field(pattern):
            matches = [m[1] for line in fields if (m := re.fullmatch(pattern, line))]
            if len(matches) != 1:
                raise ValueError("missing or duplicate progress field")
            return matches[0]

        if (int(field(r"mCreationTimeMs=(\d+)")) != created_ms or field(r"android.progressMax=Integer \((\d+)\)") != "100"
                or field(r"android.progressIndeterminate=Boolean \((\w+)\)") != "false"):
            raise ValueError("notification instance or progress scale changed")
        updated = int(field(r"mUpdateTimeMs=(\d+)"))
        percent = int(field(r"android.progress=Integer \((\d+)\)"))
        if not created_ms <= updated <= failure_ms or percent > 100 or (values and updated < values[-1][0]):
            raise ValueError("invalid progress value or timestamp")
        if values and updated == values[-1][0] and percent != values[-1][1]:
            raise ValueError("ambiguous progress at the same timestamp")
        if not values or values[-1] != (updated, percent):
            values.append((updated, percent))
    if not values:
        raise ValueError("missing progress samples")
    return {"snapshot_count": len(files), "distinct_updates_observed": len(values),
            "first_percent": values[0][1], "last_percent": values[-1][1], "highest_percent": max(p for _, p in values),
            "ms_from_last_observed_update_to_failure": failure_ms - values[-1][0]}


def notification_control(folder, run_name, start, end):
    trial = json.loads((folder / "trial.json").read_bytes())
    before, enabled = trial["before"], trial["enabled"]
    ignored = {"POST_NOTIFICATION: ignore", "Uid mode: POST_NOTIFICATION: ignore"}
    allowed = {"POST_NOTIFICATION: allow", "Uid mode: POST_NOTIFICATION: allow", "Default mode: allow"}
    if (before["granted"] is not False or enabled["granted"] is not True
            or before["flags"] != enabled["flags"] or before != trial["restored"]
            or ignored.isdisjoint(before["appops"].splitlines()) or allowed.isdisjoint(enabled["appops"].splitlines())
            or not ignored.isdisjoint(enabled["appops"].splitlines())):
        raise ValueError("notification permission control incomplete")
    return notification_records(folder, run_name, start, end, trial)


def notification_records(folder, run_name, start, end, trial=None):
    collector = (folder / "collector.txt").read_text().splitlines()
    if not collector or collector[0] != run_name:
        raise ValueError("notification control belongs to a different update")
    result = {}
    for name, number in (("progress", 2131832596), ("failure", 2131832594)):
        lines = [line.strip() for line in (folder / f"notice_{number}.txt").read_text(encoding="utf8").splitlines()]
        headers = [line for line in lines if line.startswith("NotificationRecord(")]
        pattern = (rf" pkg=com\.dragon\.read user=UserHandle\{{0\}} id={number} tag=null .*?"
                   rf" key=(0\|com\.dragon\.read\|{number}\|null\|\d+): Notification\(channel=update_channel_01 ")
        header = re.search(pattern, headers[0]) if len(headers) == 1 else None
        if not header:
            raise ValueError("invalid active reader notification")
        times = [int(line.split("=")[1]) for line in lines if re.fullmatch(r"mCreationTimeMs=\d+", line)]
        if len(times) != 1 or not start * 1000 <= times[0] <= end * 1000:
            raise ValueError("notification timestamp outside update")
        if name == "failure":
            if ((trial is not None and header[1] not in trial["active_after_update"])
                    or "android.text=String (下载更新失败)" not in lines):
                raise ValueError("missing active download failure")
            if trial is not None and (trial.get("follow_failure") or (folder / "notification_click.json").exists()):
                result["click"] = failure_notification_click(folder, lines, header[1], times[0])
            if trial is None or trial.get("sample_progress"):
                result["progress_samples"] = progress_samples(folder / "progress_samples", progress_key, progress_created, times[0])
        else:
            if "android.progressMax=Integer (100)" not in lines:
                raise ValueError("missing download progress maximum")
            progress_key, progress_created = header[1], times[0]
        result[name + "_ms_from_start"] = times[0] - int(start * 1000)
    if result["progress_ms_from_start"] >= result["failure_ms_from_start"]:
        raise ValueError("notification timestamps out of order")
    return result


def verify(folder, notices_folder=None, *, progress_folder=None):
    trial = json.loads((folder / "trial.json").read_bytes())
    batch = [""]
    if (folder / "system_continued.log").exists():
        batch.append("_continued")
    system = [log_rows(folder / ("system" + suffix + ".log")) for suffix in batch]
    poll_segments = [polls(folder / ("poll" + suffix + ".txt")) for suffix in batch]
    last_marker = trial["marker"]
    cutover = None
    boundaries = None
    if trial.get("device_window_receipts"):
        if len(batch) != 1:
            raise ValueError("device window receipts require a single segment")
        boundaries, observed_markers = device_window(
            folder, last_marker, system[0], readbacks=trial.get("device_window_readbacks", False))
        start, end = boundaries["begin"][0], boundaries["end"][1]
        control = boundaries["control"][0]
    else:
        first_marker = next((msg for _, tag, msg in system[0] if tag == "UpdateWindow" and msg.endswith("_begin")), None)
        if first_marker is None:
            raise ValueError("first capture begin marker missing")
        if len(batch) == 1 and first_marker != last_marker + "_begin":
            raise ValueError("first marker differs from trial")
        start = marker_time(system[0], first_marker)
        end = marker_time(system[-1], last_marker + "_end")
        control = marker_time(system[-1], last_marker + "_control")
    if len(batch) > 1:
        handoff = last_marker + "_begin"
        cutover = marker_time(system[-1], handoff)
        if marker_time(system[0], handoff) != cutover:
            raise ValueError("system log segments do not overlap")
        if poll_segments[0][-1][0] < poll_segments[-1][0][0]:
            raise ValueError("directory samples did not overlap at handoff")
    if not start < end < control:
        raise ValueError("invalid observation window")

    events = sorted(set(row for segment in system for row in segment))
    activity_tags = {"wm_create_activity", "wm_resume_activity", "ActivityTaskManager"}
    def launched(tag, msg):
        return tag in activity_tags and (tag != "ActivityTaskManager" or "START u" in msg)
    settings_times = [t for t, tag, msg in events if launched(tag, msg) and "com.android.settings/" in msg]
    settings_observed = (any(end <= t and t + MILLISECOND <= control for t in settings_times) if boundaries
                         else any(end < t < control for t in settings_times))
    if not settings_observed:
        raise ValueError("settings activity control missing from system log")
    rows = sorted((row for part in poll_segments for row in part), key=lambda row: row[0])
    if rows[0][0] < start or rows[-1][0] > end:
        raise ValueError("directory sampling falls outside marked window")
    if boundaries:
        if rows[0][0] < boundaries["begin"][1] or rows[-1][0] + MILLISECOND > boundaries["end"][0]:
            raise ValueError("directory samples overlap a window marker")
        if any(launched(tag, msg) and t < upper and t + MILLISECOND > lower
               for t, tag, msg in events for lower, upper in (boundaries["begin"], boundaries["end"])):
            raise ValueError("activity launch overlaps a window marker")
    max_gap = max(b[0] - a[0] for a, b in zip(rows, rows[1:]))
    files = [(t, name, size) for t, sizes in rows for name, size in sizes.items()]
    if not files:
        raise ValueError("no download observed")
    last_file = max(t for t, _, _ in files)
    first_empty = next(t for t, sizes in rows if t > last_file and not sizes)
    if rows[-1][0] - first_empty < 15:
        raise ValueError("missing post-removal observation interval")
    before = sessions(folder / "installs_before.txt")
    after = sessions(folder / "installs_after.txt")
    launched_in_window = [(tag, msg) for t, tag, msg in events if start <= t <= end and launched(tag, msg)]
    errors = set()
    parser_times = set()
    last_parse_by_pid = {}
    notices = []
    sign_errors = []
    update_timeouts = []
    timeout_times = []
    diagnostics = ("signature not match", "md5 not match", "downloaded file not exist", "ERR_TTNET_APP_TIMED_OUT")
    for suffix, segment in zip(batch, poll_segments):
        for t, pid, tag, msg in process_log_rows(folder / ("app" + suffix + ".log")):
            if start <= t <= end:
                if tag == "PackageParser" and "/files/update/update.apk.part " in msg:
                    parser_times.add(t)
                    last_parse_by_pid[pid] = max(t, last_parse_by_pid.get(pid, t))
                # Select one recording of the overlap, preserving same-millisecond entries.
                selected = cutover is None or (t >= cutover) == (suffix == "_continued")
                if selected and (timeout := update_timeout(tag, msg)):
                    timeout["ms_from_start"] = int((t - start) * 1000)
                    timeout["temporary_file_after_log"] = progress_after_timeout(segment, t)
                    update_timeouts.append(timeout)
                    if timeout["apk_version"] == "7.4.7.32":
                        timeout_times.append(t)
                if tag == "UpdateHelper" and selected:
                    if notice := DISABLED_NOTICE.fullmatch(msg):
                        notices.append((t, pid, notice[1], int(notice[2])))
                    elif msg == "sign check error":
                        sign_errors.append((t, pid))
                for term in diagnostics:
                    if term.casefold() in msg.casefold():
                        errors.add((t, tag, term))
    result = {
        "window_seconds": float(end - start),
        "update_apk_timeouts": update_timeouts,
        "max_sample_gap_seconds": float(max_gap),
        "sample_gap_over_five_seconds": max_gap > 5,
        "empty_directory_seconds": float(rows[-1][0] - first_empty),
        "max_bytes_by_name": {name: max(n for _, f, n in files if f == name) for name in sorted({f for _, f, _ in files})},
        "activity_launch_or_resume_records": len(launched_in_window),
        "installer_activity_records": sum("packageinstaller" in msg.lower() for _, msg in launched_in_window),
        "candidate_parser_seconds": [float(t - start) for t in sorted(parser_times)],
        "sign_check_errors_after_parse": [
            {"pid": pid, "ms_after_parse": int((t - last_parse_by_pid[pid]) * 1000)}
            for t, pid in sorted(sign_errors) if pid in last_parse_by_pid and t >= last_parse_by_pid[pid]
        ],
        "disabled_notifications_after_parse": [
            {"pid": pid, "ms_after_parse": int((t - last_parse_by_pid[pid]) * 1000),
             "operation": operation, "id": number}
            for t, pid, operation, number in sorted(notices, key=lambda row: row[0])
            if pid in last_parse_by_pid and t > last_parse_by_pid[pid]
        ],
        "session_ids_equal_by_section": before == after,
        "sessions_before": {group: len(ids) for group, ids in before.items()},
        "sessions_after": {group: len(ids) for group, ids in after.items()},
        "app_diagnostic_hits": [{"seconds": float(t - start), "tag": tag, "text": text}
                                for t, tag, text in sorted(errors)],
        "chapter_warning_restored": trial["chapter_warning_restored"],
        "installed_sha256": trial["installed_sha256"],
    }
    digest_file = folder / "file_digest.txt"
    if digest_file.exists():
        match = re.fullmatch(r"fd=([34])\s+([0-9a-f]{64})\s+-\s*", digest_file.read_text(encoding="ascii"))
        if not match:
            raise ValueError("incomplete device digest")
        result["digest_source"] = "update.apk.part" if match[1] == "4" else "update.apk.part.tp"
        result["download_sha256"] = match[2]
        result["matches_prior_candidate"] = match[2] == CANDIDATE_SHA256
    descriptor = folder / "path_observer" / "descriptor.txt"
    check_watch = trial.get("watch_update_inode", False) or descriptor.with_name("inode_watch.info").exists()
    if descriptor.exists() or check_watch:
        result["held_candidate"] = held_candidate(descriptor, start, end, check_watch=check_watch)
    if trial.get("track_update_transfer"):
        if not boundaries or not trial.get("device_window_readbacks"):
            raise ValueError("transfer capture requires confirmed update markers")
        result["download_transfer"] = transfer_identity(
            descriptor.with_name("transfer.txt"), boundaries["begin"][1], boundaries["end"][0], timeout_times)
    event_file = folder / "dir_events.txt"
    changes, monitor_times = [], {}
    if event_file.exists():
        changes, monitor_times = directory_trace(event_file)
        result["update_directory_events"] = changes
    result["candidate_disappearance"] = candidate_disappearance(
        poll_segments, start, changes, monitor_times, last_parse_by_pid, notices)
    if boundaries:
        result["device_window"] = {
            "logcat_markers": observed_markers,
            "duration_lower_seconds": float(boundaries["end"][0] - boundaries["begin"][1]),
            "duration_upper_seconds": float(end - start),
        }
        if trial.get("device_window_readbacks"):
            result["device_window"]["main_buffer_readbacks"] = ["begin", "end", "control"]
    if trial.get("observe_update_path"):
        from verify_reader_archive_parser_calls import destination_samples, disappearance_to_notice

        if not boundaries or not trial.get("device_window_readbacks"):
            raise ValueError("path comparison requires confirmed update markers")
        marked_window = (int(boundaries["begin"][1] * 1000000), int(boundaries["end"][0] * 1000000))
        failures = [(int(t * 1000), pid) for t, pid, op, number in notices if op == "notify" and number == 2131832594]
        result["failure_log_minus_path_disappearance_us"] = disappearance_to_notice(
            folder / "path_observer", marked_window=marked_window, host_failures=failures)
        if trial.get("sample_update_destination"):
            result["update_destination"] = destination_samples(folder / "path_observer", marked_window)
    if notices_folder is not None:
        result["notification_control"] = notification_control(notices_folder, folder.name, start, end)
    if progress_folder is not None:
        result["notification_progress"] = notification_records(progress_folder, folder.name, start, end)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    notifications = parser.add_mutually_exclusive_group()
    notifications.add_argument("--notification-control", type=Path, help="permission snapshots and active system notifications")
    notifications.add_argument("--notification-progress", type=Path, help="progress snapshots and failure notice from the same run")
    args = parser.parse_args()
    print(json.dumps(verify(args.folder, args.notification_control, progress_folder=args.notification_progress), indent=2))
