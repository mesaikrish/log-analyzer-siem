# 📊 Log Analyzer — Mini SIEM

A Python mini-SIEM (Security Information and Event Management) tool that parses authentication and web-server logs, correlates events, and raises alerts for brute-force attacks, port scans, and error spikes.

> BTech CSE (Cyber Security) portfolio project by [@mesaikrish](https://github.com/mesaikrish).
> ⚠️ **Educational / authorised use only.** Analyse only logs from systems you own or are authorised to monitor.

## Features
- Parses Linux auth logs (`Failed password`, `Accepted password`) and Apache/Nginx access logs
- **Brute-force detection** — repeated failed logins from one IP
- **Port-scan / probing detection** — many 404s or distinct paths from one IP
- **Error-spike detection** — high 4xx/5xx ratio
- Top talkers: busiest IPs, most-targeted users, status-code summary
- Severity-rated alerts (LOW / MEDIUM / HIGH / CRITICAL) with evidence counts
- `--demo` mode with built-in sample logs; JSON output with `--json`
- Zero dependencies — Python standard library only

## Tech Stack
Python 3.8+ · `re`, `collections`, `argparse`, `json`

## Usage
```bash
git clone https://github.com/mesaikrish/log-analyzer-siem.git
cd log-analyzer-siem
python log_analyzer_siem.py --demo
python log_analyzer_siem.py /var/log/auth.log
python log_analyzer_siem.py access.log --threshold 10 --json
```

Example alert:
```text
[CRITICAL] Possible brute force: 42 failed logins from 203.0.113.7 (users: root, admin)
[HIGH] Possible scanning/probing: 31 distinct 404 paths from 198.51.100.9
```

## How It Works
Regex parsers normalise each line into events (IP, user, status, path, success/failure). Counters aggregate per IP/user, then threshold rules — the same idea as SIEM correlation rules — convert patterns into alerts. A real SIEM adds ingestion pipelines, dashboards, and threat-intel enrichment; this project demonstrates the core detection logic.

## Future Improvements
- Time-window correlation (failures within 5 minutes), GeoIP enrichment
- Tail/follow mode, syslog ingestion, SQLite storage and a web dashboard
- MITRE ATT&CK mapping for each alert type

## Author
**mesaikrish** — BTech CSE, Cyber Security. Open to internships and collaboration.

## Licence
MIT — free to use for learning.
