"""Parses SSH login events from a Linux auth.log file."""

import re
from datetime import datetime


def parse_auth_log(path):
    """Read an auth.log file and extract SSH login events.

    Detects four event types: failed logins, accepted logins,
    invalid usernames, and connections dropped by SSH's penalty system.

    Args:
        path (str): The path to the auth.log file.

    Returns:
        list: One dict per event, with "type", "user", "ip" and "time" keys.
            "user" is None for penalty events.
    """
    events = []  # Holds one event per matching log line

    with open(path) as f:
        for line in f:
            # Matches failed logins for both real and non-existent users,
            # capturing the username (group 1) and source IP (group 2)
            m = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", line)

            # Check each line against the event patterns, lines matching none are skipped
            if m:
                t = datetime.fromisoformat(line.split()[0])  # splits first word(time) from line
                events.append({'type': "failed", 'user': m.group(1), 'ip': m.group(2), 'time': t})

            elif m := re.search(r"Accepted (?:password|publickey) for (\S+) from (\S+)", line):
                t = datetime.fromisoformat(line.split()[0]) 
                events.append({'type': "accepted", 'user': m.group(1), 'ip': m.group(2), 'time': t})

            elif m:= re.search(r"Invalid user (\S+) from (\S+)", line):
                t = datetime.fromisoformat(line.split()[0]) 
                events.append({'type': "invalid", 'user': m.group(1), 'ip': m.group(2), 'time': t})

            elif m := re.search(r"drop connection .* from \[(\S+)\].* on \[(\S+)\].* penalty:", line):
                t = datetime.fromisoformat(line.split()[0]) 
                events.append({'type': "penalty", 'user': None, 'ip': m.group(1), 'time': t})

           
    return events