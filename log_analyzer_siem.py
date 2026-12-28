"""Log Analyzer - mini SIEM.

Parses auth/web logs and raises brute-force, scanning and error-spike alerts.
Educational/authorised use only. Author: mesaikrish (BTech CSE, Cyber Security).
"""
import argparse, json, re
from collections import Counter, defaultdict

AUTH_FAIL = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
AUTH_OK = re.compile(r"Accepted password for (\S+) from (\d+\.\d+\.\d+\.\d+)")
WEB = re.compile(r'^(\d+\.\d+\.\d+\.\d+) \S+ \S+ \[[^]]+\] "(\w+) ([^" ]+)[^"]*" (\d{3})')
DEMO = ([f"Dec 28 10:0{i%10}:00 srv sshd: Failed password for root from 203.0.113.7 port 22" for i in range(25)]
        + [f'198.51.100.9 - - [28/Dec/2026:10:01:00 +0000] "GET /probe{i} HTTP/1.1" 404 123' for i in range(20)]
        + ["Dec 28 10:02:00 srv sshd: Accepted password for mesaikrish from 192.168.1.5 port 22"])

def analyse(lines, threshold=10):
    failed, failed_users, ok, ips, statuses, notfound_paths = Counter(), defaultdict(set), Counter(), Counter(), Counter(), defaultdict(set)
    events = 0
    for line in lines:
        m = AUTH_FAIL.search(line)
        if m:
            events += 1; failed[m.group(2)] += 1; failed_users[m.group(2)].add(m.group(1)); ips[m.group(2)] += 1; continue
        m = AUTH_OK.search(line)
        if m:
            events += 1; ok[m.group(2)] += 1; ips[m.group(2)] += 1; continue
        m = WEB.match(line)
        if m:
            events += 1; ip, method, path, status = m.groups(); ips[ip] += 1; statuses[status] += 1
            if status == "404": notfound_paths[ip].add(path)
    alerts = []
    for ip, count in failed.most_common():
        if count >= threshold:
            sev = "CRITICAL" if count >= 20 else "HIGH"
            alerts.append({"severity": sev, "type": "brute_force", "ip": ip, "count": count,
                           "detail": f"{count} failed logins from {ip} (users: {', '.join(sorted(failed_users[ip]))})"})
            if ok.get(ip):
                alerts.append({"severity": "CRITICAL", "type": "success_after_failures", "ip": ip, "count": ok[ip],
                               "detail": f"Successful login from {ip} after {count} failures - investigate immediately"})
    for ip, paths in notfound_paths.items():
        if len(paths) >= threshold:
            alerts.append({"severity": "HIGH", "type": "scanning", "ip": ip, "count": len(paths),
                           "detail": f"{len(paths)} distinct 404 paths from {ip} (possible scanning/probing)"})
    total_web = sum(statuses.values())
    errors = sum(v for k, v in statuses.items() if k[0] in "45")
    if total_web and errors / total_web > 0.5 and errors >= threshold:
        alerts.append({"severity": "MEDIUM", "type": "error_spike", "ip": None, "count": errors,
                       "detail": f"{errors}/{total_web} web responses are 4xx/5xx"})
    return {"events": events, "top_ips": ips.most_common(5), "statuses": dict(statuses), "alerts": alerts}

def main():
    p = argparse.ArgumentParser(description="Mini SIEM log analyser (authorised use only).")
    p.add_argument("logfile", nargs="?", help="auth.log or access.log to analyse")
    p.add_argument("--demo", action="store_true", help="analyse built-in sample logs")
    p.add_argument("--threshold", type=int, default=10)
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    if a.demo: lines = DEMO
    elif a.logfile: lines = open(a.logfile, encoding="utf-8", errors="ignore").read().splitlines()
    else: p.print_help(); return
    r = analyse(lines, a.threshold)
    if a.json: print(json.dumps(r, indent=2)); return
    print(f"Parsed {r['events']} event(s)")
    print("Top IPs:", ", ".join(f"{ip} ({n})" for ip, n in r["top_ips"]) or "none")
    if r["statuses"]: print("HTTP statuses:", r["statuses"])
    if not r["alerts"]: print("No alerts. No suspicious pattern crossed the threshold.")
    for alert in r["alerts"]: print(f"[{alert['severity']}] {alert['detail']}")

if __name__ == "__main__":
    main()
