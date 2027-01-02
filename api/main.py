"""FastAPI backend for the authwatch dashboard.

Runs the authwatch parser and detection rules on a log file and serves
the results as JSON for the React frontend.
"""

from fastapi import FastAPI
from authwatch.parser import parse_auth_log
from authwatch.rules import run_all_rules

app = FastAPI()


@app.get("/api/health")
def health():
    """Check that the server is running."""
    status_dict = {"status": "ok"}

    return status_dict


@app.get("/api/report")
def report():
    """Parse the sample auth.log, run all detection rules, and return the alerts."""
    alerts = run_all_rules(parse_auth_log("tests/sample_auth.log"))

    return alerts