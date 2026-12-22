"""Turn one sshd log line into a small dict, or None if the line is not a login result."""
import re
from datetime import datetime, timedelta

FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port")
ACCEPTED = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+) port")
STAMP = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d)\s+(\S+)")


def parse_line(line, now=None):
    m = STAMP.match(line)
    if not m:
        return None
    now = now or datetime.now()
    try:
        when = datetime.strptime(f"{now.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    if when > now + timedelta(days=1):      # syslog has no year: a "Dec" line read in January is last year's
        when = when.replace(year=now.year - 1)
    for rx, kind in ((FAILED, "FAILED"), (ACCEPTED, "ACCEPTED")):
        hit = rx.search(line)
        if hit:
            return {"time": when, "host": m.group(2), "kind": kind, "user": hit.group(1), "ip": hit.group(2)}
    return None
