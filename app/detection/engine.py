"""Rule-based detections. Each rule returns a dict or None."""

BRUTE_FORCE_ATTEMPTS = 5      # failed logins that make a brute force (also used when attempts are spread over events)

RULES = [
    {"id": "BRUTE_FORCE", "title": "Brute force login", "severity": "HIGH",
     "logic": f"LOGIN_FAILED with {BRUTE_FORCE_ATTEMPTS} or more attempts"},
    {"id": "PORT_SCAN", "title": "Port scan", "severity": "MEDIUM",
     "logic": "PORT_SCAN touching 20 or more ports"},
    {"id": "PRIVILEGE_ESCALATION", "title": "Privilege escalation", "severity": "CRITICAL",
     "logic": "Any PRIVILEGE_ESCALATION event"},
    {"id": "SUSPICIOUS_LOGIN", "title": "Login from a new country", "severity": "MEDIUM",
     "logic": "LOGIN_SUCCESS flagged as new_country"},
    {"id": "DATA_EXFILTRATION", "title": "Large outbound transfer", "severity": "HIGH",
     "logic": "DATA_TRANSFER above 500 MB to an external host"},
    {"id": "BRUTE_FORCE_SUCCESS", "title": "Login succeeded after brute force", "severity": "CRITICAL",
     "logic": f"LOGIN_SUCCESS after {BRUTE_FORCE_ATTEMPTS} or more failed attempts from the same IP within 5 minutes"},
]


def _num(meta: dict, key: str) -> float:
    """Read a numeric metadata field safely. Bad or missing values count as 0 instead of crashing."""
    try:
        v = meta.get(key, 0)
        return 0.0 if isinstance(v, bool) else float(v)
    except (TypeError, ValueError):
        return 0.0


def detect_event(event: dict) -> list:
    kind = str(event.get("event_type", "")).strip().upper()
    meta = event.get("metadata") or {}
    hits = []

    if kind == "LOGIN_FAILED" and _num(meta, "attempts") >= BRUTE_FORCE_ATTEMPTS:
        hits.append({"type": "BRUTE_FORCE", "severity": "HIGH",
                     "reason": f"{meta.get('attempts')} failed login attempts in a short window"})
    if kind == "PORT_SCAN" and _num(meta, "ports_scanned") >= 20:
        hits.append({"type": "PORT_SCAN", "severity": "MEDIUM",
                     "reason": f"{meta.get('ports_scanned')} ports probed from one source"})
    if kind == "PRIVILEGE_ESCALATION":
        hits.append({"type": "PRIVILEGE_ESCALATION", "severity": "CRITICAL",
                     "reason": f"Account {meta.get('account', 'unknown')} gained elevated rights"})
    if kind == "LOGIN_SUCCESS" and meta.get("new_country"):
        hits.append({"type": "SUSPICIOUS_LOGIN", "severity": "MEDIUM",
                     "reason": f"Successful login from a new country ({meta.get('country', 'unknown')})"})
    if kind == "DATA_TRANSFER" and _num(meta, "megabytes") >= 500 and meta.get("external"):
        hits.append({"type": "DATA_EXFILTRATION", "severity": "HIGH",
                     "reason": f"{meta.get('megabytes')} MB sent to an external host"})
    return hits
