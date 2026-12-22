"""Replay a real SSH auth log through CyberSentinel.

Reads sshd lines, groups failed logins per source IP into time windows, and sends each
group to POST /ingest as one LOGIN_FAILED event (with the real number of attempts).
Successful logins are sent as LOGIN_SUCCESS events.

Usage:
    python tools/ssh_log_replay.py data/OpenSSH_2k.log --dry-run
    python tools/ssh_log_replay.py data/OpenSSH_2k.log --url http://127.0.0.1:8000
"""
import argparse
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+) port")
STAMP = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)")


def parse(path, year=2024):
    """Yield (time, host, kind, user, ip) for the lines we understand. Syslog has no year, so one is assumed."""
    total = 0
    with open(path, errors="replace") as f:
        for line in f:
            total += 1
            m = STAMP.match(line)
            if not m:
                continue
            when = datetime.strptime(f"{year} {m.group(1)}", "%Y %b %d %H:%M:%S")
            host = m.group(2)
            for rx, kind in ((FAILED, "FAILED"), (ACCEPTED, "ACCEPTED")):
                hit = rx.search(line)
                if hit:
                    yield when, host, kind, hit.group(1), hit.group(2)
                    break
    parse.total_lines = total


def build_events(rows, window_minutes=5):
    """Group failures by (ip, window). A new window starts when a gap longer than the window appears."""
    window = timedelta(minutes=window_minutes)
    groups = defaultdict(list)  # ip -> list of open groups
    events = []
    for when, host, kind, user, ip in rows:
        if kind == "ACCEPTED":
            events.append((when, {"event_type": "LOGIN_SUCCESS", "source_ip": ip, "target_system": host,
                                  "severity_hint": "LOW",
                                  "metadata": {"user": user, "source": "ssh_log"}}))
            continue
        g = groups[ip][-1] if groups[ip] else None
        if g is None or when - g["last"] > window:
            g = {"first": when, "last": when, "host": host, "attempts": 0, "users": set()}
            groups[ip].append(g)
        g["last"] = when
        g["attempts"] += 1
        g["users"].add(user)
    for ip, gs in groups.items():
        for g in gs:
            events.append((g["first"], {
                "event_type": "LOGIN_FAILED", "source_ip": ip, "target_system": g["host"],
                "severity_hint": "HIGH" if g["attempts"] >= 5 else "LOW",
                "metadata": {"attempts": g["attempts"], "distinct_users": len(g["users"]),
                             "sample_user": sorted(g["users"])[0],
                             "window_seconds": int((g["last"] - g["first"]).total_seconds()),
                             "source": "ssh_log"}}))
    events.sort(key=lambda e: e[0])
    return [e for _, e in events]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logfile")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--window", type=int, default=5, help="minutes of activity grouped into one event")
    ap.add_argument("--limit", type=int, default=0, help="send at most this many events (0 = all)")
    ap.add_argument("--key", default=os.getenv("INGEST_KEY", ""), help="ingest key (or set INGEST_KEY)")
    ap.add_argument("--dry-run", action="store_true", help="parse and summarise, send nothing")
    a = ap.parse_args()

    rows = list(parse(a.logfile))
    events = build_events(rows, a.window)
    if a.limit:
        events = events[: a.limit]
    fails = sum(1 for r in rows if r[2] == "FAILED")
    ips = {r[4] for r in rows}
    print(f"Read {parse.total_lines} log lines: {fails} failed logins, "
          f"{len(rows) - fails} successful logins, {len(ips)} distinct IPs")
    print(f"Grouped into {len(events)} events ({a.window}-minute windows per IP)")
    if a.dry_run:
        for e in events[:5]:
            print("  ", e["event_type"], e["source_ip"], e["metadata"])
        return

    import requests
    sent = detected = 0
    for e in events:
        try:
            r = requests.post(f"{a.url}/ingest", json=e, headers={"X-Ingest-Key": a.key} if a.key else {}, timeout=30)
        except requests.exceptions.ConnectionError:
            sys.exit(f"Cannot reach {a.url}. Is the backend running?")
        if r.status_code in (401, 403):
            sys.exit("The backend refused the key. Set INGEST_KEY (same value) on both sides.")
        if r.status_code != 200:
            print("  rejected:", r.status_code, r.text[:120])
            continue
        sent += 1
        detected += bool(r.json()["detections"])
        if sent % 25 == 0:
            print(f"  sent {sent}/{len(events)}")
    print(f"Done. Sent {sent} events, {detected} triggered a detection rule.")


if __name__ == "__main__":
    main()
