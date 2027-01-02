"""FastAPI backend for the authwatch dashboard.

Runs the authwatch parser and detection rules on a log file and serves
the results as JSON for the React frontend.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from authwatch.parser import parse_auth_log
from authwatch.rules import run_all_rules


app = FastAPI()
# Let the React dev server (Vite, port 5173) read this API's data.
# Only our frontend is allowed, not every site.
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"], allow_methods=["GET"])


@app.get("/api/health")
def health():
    """Check that the server is running."""
    status_dict = {"status": "ok"}

    return status_dict


@app.get("/api/report")
def report():
    """Parse the sample auth.log, run all detection rules, and return a summary and the alerts."""
    parsed = parse_auth_log("tests/sample_auth.log")
    alerts = run_all_rules(parsed)
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    total_events = len(parsed)
    total_alerts = len(alerts)

    # Count how many alerts there are at each severity level
    for alert in alerts:
        level = alert["severity"]
        by_severity[level] += 1

    summary = {"total_events": total_events, "total_alerts": total_alerts, "by_severity": by_severity}

    return {"summary": summary, "alerts": alerts}

