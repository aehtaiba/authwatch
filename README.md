# authwatch

A command-line tool that reads a Linux server's SSH login log (`auth.log`) and detects attacks: brute force, slow brute force, username guessing, and likely break-ins. Each alert comes with a severity and a suggested fix.

![Example authwatch report](docs/report.png)

## Why I built this

After building a home lab and running a brute-force attack against my own server, I looked at the defender's side: hundreds of log lines, with the important ones buried among session and PAM noise. authwatch turns that log into a short, severity-ranked report, so the question "was I attacked, and did they get in?" takes seconds to answer.

## Features

- **Parse** `auth.log` into events: failed logins, accepted logins, invalid usernames, and connections dropped by SSH's penalty system
- **Detect five attack patterns**, from a successful break-in down to the server defending itself
- **Sliding-window brute-force detection**: 5 failures within 60 seconds from one IP
- **Catch "low and slow" attackers** who spread attempts out to stay under thresholds
- **Markdown report** with a one-line verdict, a summary, and a fix for every alert
- **JSON output** for other tools to consume

## Detection rules

| Severity | Rule | Triggers when |
|---|---|---|
| CRITICAL | Likely compromise | An IP logs in successfully after 5+ failed attempts |
| HIGH | Brute force | 5+ failed logins from one IP within 60 seconds |
| MEDIUM | Username guessing | An IP tries usernames that don't exist |
| LOW | Slow brute force | 5+ failed logins spread out over time |
| INFO | Server defended | SSH dropped connections from an IP after repeated failures |

## Installation

Requires Python 3.10+.

```bash
git clone https://github.com/aehtaiba/authwatch.git
cd authwatch
python -m venv .venv
```

Activate the virtual environment (`.venv\Scripts\activate` on Windows, `source .venv/bin/activate` on macOS/Linux).

## Usage

Copy a server's log first (reading it needs admin rights):

```bash
sudo cp /var/log/auth.log ~/auth.log
```

Then copy it into a `logs/` folder in this project (for example with `scp`).

**Print a report:**

```bash
python -m authwatch analyze logs/auth.log
```

**Save it as Markdown:**

```bash
python -m authwatch analyze logs/auth.log --output logs/report.md
```

**Output JSON instead:**

```bash
python -m authwatch analyze logs/auth.log --json
```

## Example output

From a brute-force attack run in my home lab:

```
**Verdict: 4 alerts found. Highest severity: CRITICAL**

## CRITICAL

### Likely compromise (10.0.2.4)
- **What happened:** 26 failed logins, then a successful login as testuser at 14:36:20
- **Fix:** Reset this account's password, review what it accessed, and switch SSH to key-based logins

## HIGH

### Brute force (10.0.2.4)
- **What happened:** 5 failed logins within 60 seconds, (29 in total). Last timed attempt: 14:36:22
- **Fix:** Block this IP at the firewall, install fail2ban to auto-ban repeat attackers, and use SSH keys instead of passwords
```

## Home lab

authwatch was built and tested against real attack data from an isolated lab in VirtualBox:

- **Ubuntu Server 26.04**: the target, running OpenSSH
- **Kali Linux**: the attacker, running `hydra` with small username and password lists
- **A private NAT network**, so the VMs can reach each other but nothing else on my home network

One finding along the way: newer OpenSSH versions penalise IPs that keep failing and drop their connections, which stopped hydra's first run. authwatch reports these penalties as their own INFO alert.

## Running tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests build fake attackers in code (fast, slow, successful, and harmless) to check each rule fires when it should and stays quiet when it shouldn't.

## Project structure

```
authwatch/
    __main__.py  # command-line interface (analyze)
    parser.py    # reads auth.log into events with regex
    rules.py     # the five detection rules
    report.py    # builds the Markdown report
tests/           # pytest tests with a sample log and fake events
```

## Limitations and future ideas

- Only reads the newer ISO timestamp format (`2026-12-25T14:36:19+00:00`), not the older `Dec 25 14:36:19` style.
- The compromise rule has no time limit yet: failures weeks before a login would still count.
- Future ideas: live monitoring as attacks happen, automatic IP blocking, IP location lookup, and support for other log types.

## Responsible use

Only analyse logs from systems you own or have permission to monitor, and only run attacks against your own lab.

## License

MIT