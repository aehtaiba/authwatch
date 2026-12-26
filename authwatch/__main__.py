"""Command-line interface for authwatch: 'authwatch analyze <log_file>'."""


from authwatch.parser import parse_auth_log
from authwatch.rules import run_all_rules
from authwatch.report import build_report
import argparse

# Set up the command line: 'authwatch analyze <log_file> [--output <file>]'
parser = argparse.ArgumentParser(prog="authwatch")
sub = parser.add_subparsers(dest="command", required=True)

analyze_cmd = sub.add_parser("analyze", help="Analyze an SSH auth.log for attacks")
analyze_cmd.add_argument("log_file")
analyze_cmd.add_argument("--output", help="Save the report to a Markdown file instead of printing it")

args = parser.parse_args()

# Runs when the user uses the analyze command
if args.command == "analyze":
    # Parse the log, run every detection rule, then build the report
    events = parse_auth_log(args.log_file)
    alerts = run_all_rules(events)
    report = build_report(alerts, args.log_file)

    # Save to a file if --output was given, otherwise print to the screen
    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"Report saved to {args.output}")
    else:
        print(report)