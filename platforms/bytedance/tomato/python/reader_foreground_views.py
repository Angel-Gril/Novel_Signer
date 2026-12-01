"""Select the foreground reader's view hierarchy when multiple instances exist."""

import re


def resumed_instance(activities, component):
    tokens = re.findall(r"^\s*topResumedActivity=ActivityRecord\{([0-9a-f]+) u\d+ "
                        + re.escape(component) + r"(?=[}\s])", activities, re.M)
    if len(tokens) != 1:
        raise ValueError("expected one resumed instance of the reader")
    return tokens[0]


def foreground_hierarchy(dump, component, token, pid):
    sections = re.split(r"(?m)^[ \t]*ACTIVITY ", dump)[1:]
    headers = [section.partition("\n")[0].rstrip() for section in sections]
    pattern = re.compile(re.escape(component) + " " + re.escape(token) + " pid=" + re.escape(pid) + r"(?:\s|$)")
    matches = [section for header, section in zip(headers, sections) if pattern.match(header)]
    if len(matches) != 1 or "View Hierarchy:" not in matches[0]:
        raise ValueError("missing or ambiguous resumed reader hierarchy")
    return matches[0].split("View Hierarchy:", 1)[1], headers
