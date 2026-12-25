"""Detection rules for authwatch: group events by IP and flag attack patterns."""

FAILURE_THRESHOLD = 5  # Failed logins before an IP counts as attacking


def group_by_ip(events):
    """Group events by the IP address they came from.

    Args:
        events (list): Events from parse_auth_log, each with an "ip" key.

    Returns:
        dict: Maps each IP to a list of its events, in the order they appeared in the log.
    """

    by_ip = {}
    for event in events:
        if event["ip"] not in by_ip:
            by_ip[event["ip"]] = []
        by_ip[event["ip"]].append(event)

    return by_ip


def detect_compromise(by_ip):
    """Flag IPs that logged in successfully after repeated failed attempts.

    Counts each IP's failed logins in time order. An accepted login after
    FAILURE_THRESHOLD or more failures suggests a password was guessed.

    Args:
        by_ip (dict): Events grouped by IP, from group_by_ip.

    Returns:
        list: One CRITICAL alert dict per suspicious login, with "severity",
            "rule", "ip", "details" and "fix" keys.
    """

    alerts = []
    for ip, events in by_ip.items():
        fail_count = 0  # reset for each IP so counts don't carry over between attackers
        for event in events:
            if event['type'] == "failed":
                fail_count +=1
            elif event['type'] == "accepted" and fail_count >= FAILURE_THRESHOLD:
                alerts.append({'severity': "CRITICAL", 'rule': "Likely compromised", 'ip': ip, 'details': f"{fail_count} failed logins, then a successful login as {event['user']} at {event['time'].strftime('%H:%M:%S')}", 'fix': "Reset this account's password, review what it accessed, and switch SSH to key-based logins"})

    return alerts 