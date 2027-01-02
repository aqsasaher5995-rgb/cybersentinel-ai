import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from app.detection.engine import BRUTE_FORCE_ATTEMPTS

WINDOW = timedelta(minutes=5)


def is_brute_force(correlation) -> bool:
    """True when failed logins spread over several events add up to a brute force (same bar as the single-event rule)."""
    return bool(correlation) and correlation.get("type") == "BRUTE_FORCE_CLUSTER" \
        and correlation.get("attempts", 0) >= BRUTE_FORCE_ATTEMPTS


def describe(correlation: dict) -> str:
    """A plain-English line for a correlation result (used in alerts and reports)."""
    if correlation.get("type") == "BRUTE_FORCE_CLUSTER":
        return f"{correlation.get('attempts')} failed login attempts across {correlation.get('count')} events within 5 minutes"
    stages = ", ".join(correlation.get("stages", [])) if correlation.get("stages") else correlation["type"].replace("_", " ").lower()
    return f"{correlation.get('count')} related events ({stages}) within 5 minutes"


def _attempts(event) -> int:
    """How many login failures one event stands for (a grouped log event can carry many)."""
    try:
        n = int((event.get("metadata") or {}).get("attempts", 1))
    except (TypeError, ValueError):
        n = 1
    return max(n, 1)


class CorrelationEngine:
    """Looks at the last 5 minutes of activity from the same source IP.

    Counts failed login ATTEMPTS, not just events, so 4 + 4 attempts in two events is still 8 failures."""

    def __init__(self):
        self.event_store = defaultdict(list)
        self._lock = threading.Lock()

    def _now(self):
        return datetime.now(timezone.utc)

    def add_event(self, event):
        attempts = _attempts(event) if event.get("event_type") == "LOGIN_FAILED" else 0
        with self._lock:
            self.event_store[event.get("source_ip")].append(
                {"event_type": event.get("event_type"), "timestamp": self._now(), "attempts": attempts}
            )
            self._prune()

    def _prune(self):
        """Drop IPs with no recent activity so memory does not grow forever."""
        if len(self.event_store) < 500:
            return
        cutoff = self._now() - WINDOW
        for ip in [ip for ip, evs in self.event_store.items() if not evs or evs[-1]["timestamp"] <= cutoff]:
            del self.event_store[ip]

    def recent_failed_attempts(self, ip) -> int:
        cutoff = self._now() - WINDOW
        with self._lock:
            return sum(e["attempts"] for e in self.event_store.get(ip, []) if e["timestamp"] > cutoff)

    def detect_patterns(self, event):
        ip = event.get("source_ip")
        cutoff = self._now() - WINDOW
        with self._lock:
            recent = [e for e in self.event_store[ip] if e["timestamp"] > cutoff]
            self.event_store[ip] = recent

        failures = [e for e in recent if e["event_type"] == "LOGIN_FAILED"]
        total = sum(e["attempts"] for e in failures)
        if len(failures) >= 3 or (len(failures) >= 2 and total >= BRUTE_FORCE_ATTEMPTS):
            confidence = max(0.5 + 0.1 * len(failures), 0.5 + 0.02 * total)
            return {"type": "BRUTE_FORCE_CLUSTER", "severity": "HIGH",
                    "confidence": round(min(confidence, 0.99), 2),
                    "count": len(failures), "attempts": total}

        kinds = {e["event_type"] for e in recent}
        if len(kinds) >= 3:
            return {"type": "MULTI_STAGE_ACTIVITY", "severity": "HIGH", "confidence": 0.8,
                    "count": len(recent), "stages": sorted(kinds)}
        return None
