"""Detection rules for authwatch: group events by IP and flag attack patterns."""

FAILURE_THRESHOLD = 5  # Failed logins before an IP counts as attacking
WINDOW_SECONDS = 60    # how close together failures must be to count as brute force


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
                alerts.append({'severity': "CRITICAL", 'rule': "Likely compromise", 'ip': ip, 'details': f"{fail_count} failed logins, then a successful login as {event['user']} at {event['time'].strftime('%H:%M:%S')}", 'fix': "Reset this account's password, review what it accessed, and switch SSH to key-based logins"})

    return alerts 


def detect_brute_force(by_ip):
    """Flag IPs with a burst of failed logins in a short time.

    Slides a window of FAILURE_THRESHOLD failures along each IP's failed
    login times. If any window spans WINDOW_SECONDS or less, the IP is
    flagged as brute forcing. Each IP is flagged at most once.

    Args:
        by_ip (dict): Events grouped by IP, from group_by_ip.

    Returns:
        list: One HIGH alert dict per brute-forcing IP, with "severity",
            "rule", "ip", "details" and "fix" keys.
    """

    alerts = []
    for ip, events in by_ip.items():
        time_list = []
        for event in events:

            if event['type'] == "failed":
                time_list.append(event['time'])

        # Slide a window of FAILURE_THRESHOLD failures along the times        
        for i in range(len(time_list) - FAILURE_THRESHOLD + 1):
            window = time_list[i : i+FAILURE_THRESHOLD]
            if (window[-1] - window[0]).total_seconds() <= WINDOW_SECONDS:
                alerts.append({'severity': "HIGH", 'rule': "Brute force", 'ip': ip, 'details': f"{FAILURE_THRESHOLD} failed logins within {WINDOW_SECONDS} seconds, ({len(time_list)} in total). Last timed attempt: {time_list[-1].strftime('%H:%M:%S')}", 'fix': "Block this IP at the firewall, install fail2ban to auto-ban repeat attackers, and use SSH keys instead of passwords"})
                break

    return alerts


def detect_username_guessing(by_ip):
    """Flag IPs that tried to log in with usernames that don't exist.

    Attempts on non-existent accounts suggest the attacker is guessing
    common account names rather than targeting a known user.

    Args:
        by_ip (dict): Events grouped by IP, from group_by_ip.

    Returns:
        list: One MEDIUM alert dict per IP that tried invalid usernames,
            with "severity", "rule", "ip", "details" and "fix" keys.
    """

    alerts = []
    for ip, events in by_ip.items():
        usernames = []
        for event in events:
            if event['type'] == "invalid":
                usernames.append(event['user'])
        if usernames:

            # Attackers retry the same names, so remove duplicates and sort for consistent output
            unique = set(usernames)
            sorted_unique_usernames = (", ".join(sorted(unique)))
            alerts.append({'severity': "MEDIUM", 'rule': "Username guessing", 'ip': ip, 'details': f"Tried {len(unique)} non-existent usernames: {sorted_unique_usernames}", 'fix': "Disable direct root login, make sure no accounts use common names like admin, and block this IP"})

    return alerts


def detect_slow_brute_force(by_ip):
    """Flag IPs with many failed logins spread out over time.

    Catches "low and slow" attackers who space out their attempts to avoid
    the brute-force rule. IPs already flagged by detect_brute_force are
    skipped, so the same attack isn't reported twice.

    Args:
        by_ip (dict): Events grouped by IP, from group_by_ip.

    Returns:
        list: One LOW alert dict per slow-attacking IP, with "severity",
            "rule", "ip", "details" and "fix" keys.
    """

    brute_alerts = detect_brute_force(by_ip)
    brute_ips = set()  # Skip IPs the brute-force rule already caught, so fast attacks aren't reported twice    
    alerts = []
    for alert in brute_alerts:
        brute_ips.add(alert['ip'])

    for ip, events in by_ip.items():
        fail_count = 0
        for event in events:
            if event['type'] == "failed":
                fail_count += 1         
        if fail_count >= FAILURE_THRESHOLD and ip not in brute_ips:
            alerts.append({"severity": "LOW", "rule": "Slow brute force", 'ip': ip, 'details': f"{fail_count} failed logins spread over time, never {FAILURE_THRESHOLD} within {WINDOW_SECONDS} seconds", 'fix': "Monitor this IP and consider blocking it. Slow attacks are designed to stay under alert thresholds"})

    return alerts


def detect_penalties(by_ip):
    """Flag IPs whose connections were dropped by SSH's penalty system.

    Newer OpenSSH versions penalise IPs that keep failing to log in and drop
    their connections for a while. These alerts are informational: the
    server already slowed the attacker down.

    Args:
        by_ip (dict): Events grouped by IP, from group_by_ip.

    Returns:
        list: One INFO alert dict per penalised IP, with "severity",
            "rule", "ip", "details" and "fix" keys.
    """

    alerts = []
    for ip, events in by_ip.items():
        penalty_count = 0
        for event in events:
            if event['type'] == "penalty":
                penalty_count += 1
        if penalty_count > 0:  # only IPs SSH actually penalised
            alerts.append({"severity": "INFO", "rule": "Server defended", 'ip': ip, 'details': f"SSH dropped {penalty_count} connections from this IP after repeated failed logins", 'fix': "No action needed: SSH's built-in penalties slowed this attacker. Keep this protection enabled on real servers"})

    return alerts


def run_all_rules(events):
    """Run every detection rule and combine the results.

    Rules are run in severity order, so the returned list is already
    sorted from most to least serious.

    Args:
        events (list): Events from parse_auth_log.

    Returns:
        list: All alerts from every rule, CRITICAL first and INFO last.
    """

    by_ip = group_by_ip(events)
    alerts = []
    alerts.extend(detect_compromise(by_ip))
    alerts.extend(detect_brute_force(by_ip))
    alerts.extend(detect_username_guessing(by_ip))
    alerts.extend(detect_slow_brute_force(by_ip))
    alerts.extend(detect_penalties(by_ip))

    return alerts


