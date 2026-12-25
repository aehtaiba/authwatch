"""Parses SSH login events from a Linux auth.log file."""

import re
from datetime import datetime


def parse_auth_log(path):
    """Read an auth.log file and extract failed SSH login attempts.

    Args:
        path (str): The path to the auth.log file.

    Returns:
        list: One dict per failed login, with "type", "user", "ip" and "time" keys.
    """
    events = []  # Holds one event per matching log line

    with open(path) as f:
        for line in f:
            # Matches failed logins for both real and non-existent users,
            # capturing the username (group 1) and source IP (group 2)
            m = re.search(r"Failed password for (?:invalid user )?(\S+) from (\S+)", line)

            # Skips lines that aren't failed logins
            if m:
                t = datetime.fromisoformat(line.split()[0])

                events.append({'type': "failed", 'user': m.group(1), 'ip': m.group(2), 'time': t})
                 
    return events