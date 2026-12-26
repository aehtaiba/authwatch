"""Builds authwatch's Markdown report from detection alerts."""
 
# Severity order for the summary and sections, most serious first
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

def build_report(alerts, source):
    """Build a Markdown report from detection alerts.

    Starts with a one-line verdict, then a count per severity, then a
    section per severity listing each alert with what happened and how to fix it.

    Args:
        alerts (list): Alerts from run_all_rules, already sorted by severity.
        source (str): Path of the analysed log file, shown at the top of the report.

    Returns:
        str: The full report as Markdown text.
    """

    lines = []
    lines.append("# SSH Attack Report")
    lines.append(f"Log file: {source}")
    lines.append("")
    # Verdict first, so the reader knows instantly whether anything happened
    if not alerts:
        lines.append("**Verdict: No attacks detected**")

    else:
        # Alerts arrive sorted by severity, so the first one is the most serious
        lines.append(f"**Verdict: {len(alerts)} alerts found. Highest severity: {alerts[0]['severity']}**")

    lines.append("")
    lines.append("## Summary")
    lines.append("")

    for severity in SEVERITIES:
        matching = [a for a in alerts if a["severity"] == severity]
        lines.append(f"- {severity}: {len(matching)}")
    
    # One section per severity, so empty levels still show "None found"
    for severity in SEVERITIES:
        lines.append("")
        lines.append(f"## {severity}")
        matching = [a for a in alerts if a["severity"] == severity]
        if not matching:
            lines.append("- None found")
        else:
            for alert in matching:
                lines.append("")
                lines.append(f"### {alert['rule']} ({alert['ip']})")
                lines.append(f"- **What happened:** {alert['details']}")
                lines.append(f"- **Fix:** {alert['fix']}")
                
    return "\n".join(lines)



