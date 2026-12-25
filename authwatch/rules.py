"""Detection rules for authwatch: group events by IP and flag attack patterns."""

def group_by_ip(events):

    by_ip = {}
    for event in events:
        if event["ip"] not in by_ip:
            by_ip[event["ip"]] = []
        by_ip[event["ip"]].append(event)

    return by_ip